// xe_x4.tl: TL_XE=4, the leader only orders (docs/engine/xe_shard_exec.md).
// Stage 1: the sealer Z, a process forked once that builds the hot
// segment's receipts, their bloom and the block's receipts root off the
// leader L. Prefix x4_.
//
// TL_XE=4 runs everything TL_XE=3 runs (xe_nb.tl maps it to xe_mode 3 with
// xe_x4 set), with these differences, all in L's hooks of xe_x3.tl:
//   x3_hot's end   x4_hot: the hot segment's kept receipt words (status,
//                  cumulative gas, gas used, the offset of its log list)
//                  into node/import.tl's imp_kept, and a post to Z: the
//                  block's hot refs with their gas used, the block facts a
//                  receipt needs (base fee, the fee part, the fee manager
//                  and the token columns' addresses), and, when no general
//                  transaction follows (the block is the hot segment), the
//                  block's end. Z builds the hot receipts while L writes
//                  the segment into the node state, executes the general
//                  segment and waits for r3's root.
//   xe_hot_put     the receipts loop is gone (x4_put: the lanes' gas, the
//                  kept counts): no receipt tail, no bloom, no receipts
//                  trie on L for the hot segment.
//   x3_after       x4_fin: after the last execution round, when general
//                  transactions follow, a second post (the general
//                  positions' refs and their kept receipts' rows), then
//                  the wait for Z's answer: its receipts root replaces the
//                  import's (which covered the general receipts alone) and
//                  its hot bloom is ORed into the import's bloom, before
//                  xe_pipe.tl's seal reads both.
//   x3_sealed      with TL_XE4_TXR=1 Z computes the transactions root too,
//                  and it must equal the seal's (xpp_txr): Z reads the same
//                  raw bytes.
// Z's receipts are byte for byte those xe_x3.tl's x3_tail and node/
// import.tl's imp_receipt_tail put (0x76 || rlp([1, cumulative gas, bloom,
// logs]), the logs Transfer(sender, recipient, amount) by the token, for
// transferWithMemo TransferWithMemo(sender, recipient, memo; amount), and
// Transfer(sender, fee manager, fee) by the fee token), the general ones
// those imp_receipt_enc puts from their kept log lists; the root is
// xe_seal.tl's ordered trie (xsl_val, xsl_root). Z writes each hot
// receipt's log list into imp_kept_logs at the offset L gave it, so the
// RPC's kept receipts (vt_rx_save) are TL_XE=3's.
//
// Shared memory (mapped before Z's fork, MAP_SHARED): Z's control region
// (x4_sh), node/import.tl's imp_kept and imp_kept_logs (mapped here in
// place of node/rpc.tl's private ones; imp_keep is on under TL_XE=4), and
// the records and raw bytes (admission's pool slab with TL_XE_SRC=1; the v0
// feed's slab, which xe_src.tl maps shared under TL_XE=4). Every word has
// one writer; a post is a plain store of the sequence number after its
// payload (x86 keeps stores in order), an answer the same the other way.
// Z dies with L (xo_pdeath); L halts (exit 91) when Z died or refused a
// block, rather than seal a receipts root it does not have.
//
// TL_XE4_CANARY=1: Z adds 1 to the first hot receipt's cumulative gas, so
// the chain must differ (tests/node/xe_x3/run.sh); TL_XE4_CANARY=2 claims
// the ring covered without loading it (x4_covered), so a live seen entry
// the arenas never read is missed and the chain must differ. TL_XE4_LAG=<us>: Z waits
// that long before reading each request, so L often posts a block's FIN
// before Z read its HOT (Z then builds both: x4_zserve).

@deterministic;

const X4_HALT = 91;
const X4_SHB = 524288;             // Z's control region: the control page, then the block's refs
const X4_C_REQ = 0;                // L: the request's sequence number (the futex word Z sleeps on)
const X4_C_DONE = 64;              // Z: the last sequence number it answered (the futex word L sleeps on)
const X4_C_OP = 128;               // L: X4_OP_* bits
const X4_C_BLK = 136;              // L: the block's serial (a HOT post and its FIN share it)
const X4_C_H = 144;                // L: hot transactions, positions 0 .. h - 1
field X4_C_H: Len;
const X4_C_N = 152;                // L: the block's transactions (with X4_OP_FIN)
field X4_C_N: Len;
const X4_C_BF = 160;               // L: the block's base fee
field X4_C_BF: GasPrice;
const X4_C_FEE = 168;              // L: 1 when the kernel's fee part is on (xe_res_fee)
const X4_C_TXR = 176;              // L: 1: the transactions root too (TL_XE4_TXR)
const X4_C_USED = 192;             // L: imp_kept_used after the block (with X4_OP_FIN)
const X4_C_LAG = 200;              // L: TL_XE4_LAG: us Z waits before reading each request (tests: a FIN posted before Z read its HOT)
const X4_C_NAP = 208;              // Z: the word its lag waits on (never written)
const X4_C_FM = 224;               // L: the fee manager's address (20 bytes)
const X4_C_TOK = 256;              // L: token column c's address, the 20 bytes at + 32 c (XE_NTOK columns)
const X4_C_ERR = 512;              // Z: 0, else what failed (X4_E_*)
const X4_C_ZNS = 520;              // Z: ns its answer took
const X4_C_ZN = 528;               // Z: receipts it built for the answer
const X4_C_RR = 576;               // Z: the receipts root (32 bytes)
const X4_C_TR = 640;               // Z: the transactions root (32 bytes, with X4_C_TXR)
const X4_C_BL = 768;               // Z: the hot receipts' bloom (256 bytes)
const X4_A_REF = 4096;             // L: position k's ref | (k < h: its gas used; else its kept receipt's row) << 32
const X4_OP_HOT = 1;               // the hot segment's receipts (positions 0 .. h - 1)
const X4_OP_FIN = 2;               // the block's end: its n receipts, their root
const X4_STOP = 4294967295;        // the request that stops Z
const X4_E_SHAPE = 1;              // a hot record not of the shape, or past its raw bytes
const X4_E_BLK = 2;                // a FIN for a block whose HOT Z did not build
const X4_E_ROW = 3;                // a general position's kept row or log list out of range
const X4_E_ROOT = 4;               // xsl_root refused
const X4_E_BLOOM = 5;              // a general receipt's log list is not RLP
const X4_E_BUF = 6;                // the values outgrew Z's buffer
const X4_VB = 100663296;           // Z's receipt values (private)
const X4_BCB = 33554432;           // Z's address bits cache: XI_MAX entries of 32 bytes (private)
const X4_LOGS = 317;               // a transfer's kept log list: 0xf9 0x01 0x3a and two 157-byte logs
const X4_LOGM = 507;               // transferWithMemo's: 0xf9 0x01 0xf8, 157 + 190 + 157 bytes

var x4_sh: u64;                    // Z's control region (shared), mapped once before the fork
var x4_vb: u64;                    // Z: its values (private)
var x4_bc: u64;                    // Z: its bits cache (private)
var x4_pid: u64;                   // L: Z's pid (0: not started)
var x4_started: u64;               // L: 1 once x4_start ran (its @once guard)
var x4_seq: u64;                   // L: the last sequence number posted
var x4_blk: u64;                   // L: the block serial of the last HOT post
var x4_fin: u64;                   // L: 1 when the last HOT post was the block's end as well
var x4_h: u64;                     // L: the hot segment that post covered
var x4_used: u64;                  // L: the hot segment's kept log bytes (imp_kept_used after it)
var x4_on: u64;                    // L: 1 while this proposal's hot segment is Z's (x4_hot to x4_fin)
var x4_early: u64;                 // L: 1 when x4_leave posted this block's FIN (its import's last round)
var x4_tk: u64;                    // L: 1 when this proposal took Z's answer (x4_take), for x4_sealed
var x4_kforced: u64;               // L: 1 when x4_start turned imp_keep on (no RPC: x3_senders has nobody to keep senders for)
var x4_txr: u64;                   // TL_XE4_TXR
var x4_ready: u64;
var x4_zero: [u8; 32];
var x4_w: [u8; 32];                // Z: a topic word's scratch (pad32 of an address)
var x4_k1: [u8; 16] = "TL_XE4_TXR=";
var x4_k3: [u8; 16] = "TL_XE4_LAG=";
var x4_lag: u64;                   // TL_XE4_LAG (us)
// Z's per-block state
var x4_zblk: u64;                  // the block whose hot receipts it built
var x4_zh: u64;
var x4_zoff: u64;                  // the value bytes used
var x4_zvo: [u64; 32768];          // hot receipt k's value: its offset in the buffer (PR_MAXTX)
var x4_zvl: [u64; 32768];          // and length
var x4_zhbl: [u8; 256];            // the hot receipts' bloom
var x4_tad: [u8; 128];             // the token columns' addresses its bits are for (32 a column)
var x4_tbits: [u64; 4];            // token column c's bits as a log address
var x4_fmbits: u64;                // the fee manager's bits as a topic word
var x4_fmad: [u8; 32];
// counters: the last proposal's, then totals (L)
var x4_l_wus: u64;                 // us L waited for Z
var x4_l_once: u64;                // us of x4_start (Z's fork) in this proposal: a one-time cost (x3_once_us)
var x4_l_zns: u64;                 // ns Z's answers took
var x4_n_blk: u64;                 // blocks Z sealed
var x4_n_hot: u64;
var x4_n_gen: u64;
var x4_n_wus: u64;
var x4_n_zns: u64;
var x4_n_post: u64;                // posts
var x4_n_early: u64;               // FIN posts x4_leave made (before the block's roots)
var x4_loaded: u64;                // 1 once TL_XE=4 tried its one ring load (x4_ring_load)
var x4_n_cov: u64;                 // blocks whose ring and seen fill read nothing (x4_covered)
var x4_l_lus: u64;                 // us of the ring load in this proposal (a one-time cost)
var x4_n_lus: u64;                 // us of the ring load in all
var x4_n_lrd: u64;                 // values the ring load read

@span(return, X4_SHB) fn x4_shm() -> u64 {
    if x4_sh == 0 { exit(X4_HALT); }
    return x4_sh;
}

@span(return, X4_VB) fn x4_vbm() -> u64 {
    if x4_vb == 0 { exit(X4_HALT); }
    return x4_vb;
}

@span(return, X4_BCB) fn x4_bcm() -> u64 {
    if x4_bc == 0 { exit(X4_HALT); }
    return x4_bc;
}

@pre(off <= 4088) fn x4_rd(off: u64) -> u64 {
    return load64(mem_sl(x4_shm(), X4_SHB, off, 8));
}

@pre(off <= 4088) fn x4_wr(off: u64, v: u64) -> u64 {
    store64(mem_sl(x4_shm(), X4_SHB, off, 8), v);
    return 0;
}

// Position k's ref word.
@pre(k < PR_MAXTX) @span(return, 8) fn x4_ref(k: u64) -> u64 {
    return mem_sl(x4_shm(), X4_SHB, X4_A_REF + 8 * k, 8);
}

@pre(off <= 4064) @span(return, 32) fn x4_c32(off: u64) -> u64 {
    return mem_sl(x4_shm(), X4_SHB, off, 32);
}

fn x4_init() -> u64 {
    if x4_ready == 1 {
        return 0;
    }
    x4_ready = 1;
    x4_txr = 0;
    if xe_getenv(bufaddr(x4_k1), 11) == 1 {
        x4_txr = 1;
    }
    x4_lag = xe_getenv(bufaddr(x4_k3), 11);
    if x4_lag > 1000000 {
        x4_lag = 1000000;
    }
    return 0;
}

// ---- L: starting Z ------------------------------------------------------------------

// Around Z's fork: on 1 the mappings Z forks without listed
// (store/fork_skip.tl fks_scan, the rule store/state_r3.tl uses for r3's
// workers: every private writable mapping of FKS_MIN bytes or more outside
// the program's image, at or above 2^36: the node's tables, slabs and
// pools, xe's arenas and caches, the codec's pools), then MADV_DONTFORK of
// them; on 0 MADV_DOFORK of the same ranges (fks_fork; in a build over
// disk3, which has no madvise leaf, Z forks with them: tests run the
// in-memory node). Z reads none of them (its inputs are shared mappings and
// its globals), and a page L writes in one Z shares would be copied at L's
// first write and held twice for as long as Z lives.
fn x4_fork_skip(on: u64) -> u64 {
    if on == 1 {
        let n = sys_read_file(fks_path(), fks_buf(), FKS_MAPB);
        fks_scan(n, 0, 0, 0, 0);
    }
    return fks_fork(on);
}

// Z started once, at TL_XE=4's first hot segment: the kept receipts' buffers
// shared (imp_keep on), the control region mapped, then the fork. 1 when Z
// runs.
@once fn x4_start() -> u64 {
    if x4_started == 1 {
        return 1;
    }
    x4_started = 1;
    x4_init();
    // the kept receipts in shared memory (node/rpc.tl maps private ones when
    // the RPC is on: their pages released first)
    if imp_kept != 0 {
        xo_dontneed(imp_kept_m(), IMP_KEPT_REC);
    }
    if imp_kept_logs != 0 {
        xo_dontneed(imp_kept_logs_m(), IMP_KEPT_CAP);
    }
    imp_kept = xo_map(IMP_KEPT_REC, 0);
    imp_kept_logs = xo_map(IMP_KEPT_CAP, 0);
    if imp_keep == 0 {
        x4_kforced = 1;
    }
    imp_keep = 1;
    if x4_sh == 0 {
        x4_sh = xo_map(X4_SHB, XO_POP);
    }
    x4_wr(X4_C_REQ, 0);
    x4_wr(X4_C_DONE, 0);
    x4_seq = 0;
    let me = xo_getpid();
    flush();
    x4_fork_skip(1);
    let pid = xo_fork();
    if pid == 0 {
        ly_child();          // off the pinned leader's core (lib/layout.tl)
        x4_zmain(me);
        xo_exit(0);
        return 0;
    }
    x4_fork_skip(0);
    if xo_bad(pid) == 1 {
        exit(X4_HALT);
    }
    x4_pid = pid;
    return 1;
}

// ---- L: the posts -------------------------------------------------------------------

// Wait for Z's answer to sequence number q: its error word. Z's death halts
// L (exit 91): the block's receipts root is Z's.
fn x4_wait(q: u64) -> u64 {
    let sh = x4_shm();
    let it = 0;
    while it < 18446744073709551615 fuel 18446744073709551615 {
        let d = load64(mem_sl(sh, X4_SHB, X4_C_DONE, 8));
        if d == q {
            return x4_rd(X4_C_ERR);
        }
        // a short spin of loads, then futex sleeps of at most 2 ms (no
        // xo_pause: its JIT page would be a run-phase allocation here)
        if it > 256 {
            xo_wait(mem_sl(sh, X4_SHB, X4_C_DONE, 8), d, 2000000);
            if it % 64 == 0 && xo_wait4(x4_pid, 1) == x4_pid {
                exit(X4_HALT);
            }
        }
        it = it + 1;
    }
    return X4_E_ROOT;
}

// Post op (the payload written): the sequence number, then Z woken.
fn x4_post(op: u64) -> u64 {
    x4_wr(X4_C_OP, op);
    x4_seq = wadd(x4_seq, 1);
    if x4_seq >= X4_STOP {
        x4_seq = 1;
    }
    x4_wr(X4_C_REQ, x4_seq);
    xo_wake(mem_sl(x4_shm(), X4_SHB, X4_C_REQ, 8), 1);
    x4_n_post = wadd(x4_n_post, 1);
    return x4_seq;
}

// The 20 bytes at s to the control page's 32-byte field at off (zero padded).
@span(s, 20) @pre(off <= 4064) fn x4_put20(off: Off, s: u64) -> u64 {
    let d = x4_c32(off);
    store64(d, 0);
    store64(d + 8, 0);
    store64(d + 16, 0);
    store64(d + 24, 0);
    xe_cp20(d, s);
    return 0;
}

// x3_hot's end with h hot transactions (the selection's first h refs, their
// result cells x3_cell): the kept receipt words of the hot segment (status
// 1, cumulative gas, gas used, the offset of its log list: 317 bytes a
// transfer, 507 a transferWithMemo), then the HOT post, which is the
// block's end too when no general transaction follows (n == h).
fn x4_hot(h: u64, n: u64) -> u64 {
    x4_on = 0;
    x4_l_once = 0;
    if xe_x4 == 0 || h == 0 || h > n || n > PR_MAXTX {
        return 0;
    }
    if x4_started == 0 {
        let ts = imp_now_us();
        x4_start();
        x4_l_once = wsub(imp_now_us(), ts);
    }
    // the previous block's answer is read (a refused proposal's is dropped)
    if x4_seq != 0 && x4_rd(X4_C_DONE) != x4_seq {
        x4_wait(x4_seq);
    }
    x4_l_wus = 0;
    x4_l_zns = 0;
    let kept = imp_kept_m();
    let cum = 0;
    let off = 0;
    let i = 0;
    while i < h && i < PR_MAXTX fuel PR_MAXTX {
        let g = (load64(x3_cell(i)) >> 8) & X3_U32;
        let rf = xpp_ref(i);
        cum = wadd(cum, g);
        store64(x4_ref(i), (rf & X3_U32) | (g << 32));
        let r = xe_src_rec(rf);
        let row = mem_sl(kept, IMP_KEPT_REC, wmul(i, 32), 32);
        store64(row, 1);
        store64(row + 8, cum);
        store64(row + 16, g);
        store64(row + 24, off);
        if ((xr_flags(r) >> XR_K_SHIFT) & 15) == XR_K_MEMO {
            off = wadd(off, X4_LOGM);
        } else {
            off = wadd(off, X4_LOGS);
        }
        i = i + 1;
    }
    x4_used = off;
    x4_h = h;
    x4_early = 0;
    x4_blk = wadd(x4_blk, 1);
    x4_wr(X4_C_BLK, x4_blk);
    x4_wr(X4_C_H, h);
    x4_wr(X4_C_N, n);
    let ms = xe_misc();
    x4_wr(X4_C_BF, load64(ms + XM_BASEFEE));
    let fe = 0;
    if (load64(ms + XM_PARTS) & XP_FEE) != 0 {
        fe = 1;
    }
    x4_wr(X4_C_FEE, fe);
    x4_wr(X4_C_TXR, x4_txr);
    x4_wr(X4_C_LAG, x4_lag);
    x4_wr(X4_C_USED, off);
    if xi_fm < XI_MAX {
        x4_put20(X4_C_FM, mem_sl(xi_rec(xi_fm), XI_REC, 12, 20));
    }
    let t = 0;
    while t < XE_NTOK fuel XE_NTOK {
        x4_put20(X4_C_TOK + 32 * t, mem_sl(xi_trec(t), XT_REC, 12, 20));
        t = t + 1;
    }
    let op = X4_OP_HOT;
    x4_fin = 0;
    if n == h {
        op = X4_OP_HOT | X4_OP_FIN;
        x4_fin = 1;
    }
    x4_post(op);
    x4_on = 1;
    return h;
}

// xe_hot_put's receipts on L under TL_XE=4: the lanes' gas, the import's
// gas sum and the kept counts (the rows are x4_hot's, the log lists Z's).
fn x4_put(h: u64) -> u64 {
    if h > PR_MAXTX {
        return 0;
    }
    let cum = 0;
    let i = 0;
    while i < h fuel PR_MAXTX {
        let g = (load64(x3_cell(i)) >> 8) & X3_U32;
        cum = wadd(cum, g);
        imp_lanes_tx(1, g);
        i = i + 1;
    }
    imp_kept_n = h;
    imp_kept_used = x4_used;
    if x4_used > IMP_KEPT_CAP {
        imp_kept_over = 1;
    }
    imp_gas_sum = cum;
    return cum;
}

// node/import.tl's xe_leave (xe_nb.tl), after a build round's last
// transaction, before the block's end and its roots: when the round struck
// nothing (it is the last: xe_pipe.tl's rounds stop when no transaction
// failed), the block's FIN goes to Z now, so Z hashes the receipts trie
// while L waits for the state root rather than after it. The general
// positions are h .. h + cut - 1 (the import's cut ones go back to the
// queue), each at its own kept row. A round that struck one leaves the
// FIN to x4_fin, after the next round.
fn x4_leave() -> u64 {
    // (x3_jset: this execution wrote the segment, xe_hot_put; x3_arm is
    // spent by then)
    if x4_on == 0 || x4_fin == 1 || x3_jset == 0 {
        return 0;
    }
    let h = x4_h;
    let cut = imp_b_cut;
    let sk = imp_skip_m();
    if h > PR_MAXTX || cut > IMP_MAX_TX || wadd(h, cut) > PR_MAXTX {
        return 0;
    }
    let k = 0;
    while k < cut && k < IMP_MAX_TX fuel IMP_MAX_TX {
        if load8(sk + k) != 0 {
            return 0;
        }
        k = k + 1;
    }
    let n = h + cut;
    let j = h;
    while j < n && j < PR_MAXTX fuel PR_MAXTX {
        store64(x4_ref(j), (xpp_ref(j) & X3_U32) | (j << 32));
        j = j + 1;
    }
    x4_wr(X4_C_N, n);
    x4_wr(X4_C_USED, imp_kept_used);
    x4_post(X4_OP_FIN);
    x4_early = n;
    x4_n_early = wadd(x4_n_early, 1);
    return 1;
}

// After the block's last execution round (x3_after, ok): the general
// positions (h .. n - 1 of the selection, in the import's order: the
// import's index k is position h + j for the j-th it did not skip, its kept
// receipt at row h + k) posted when the HOT post was not the block's end,
// then Z's answer: its receipts root replaces the import's and its hot bloom
// joins the import's. The answer is an X4Fin: the clock (us) at its start
// when the block's FIN went to Z (posted here, or by x4_leave in the last
// round), else 0. Only x4_fin makes one (115), and x4_take reads Z's roots
// into the import's only for one, so no step takes Z's receipts root for a
// block whose FIN it did not post.
unit X4Fin = x4_fin;
fn x4_fin(ok: u64) -> X4Fin {
    if x4_on == 0 {
        return 0;
    }
    x4_on = 0;
    if ok == 0 {
        return 0;
    }
    if x3_jset == 0 {
        exit(X4_HALT);                // (never: an import that ran wrote the segment, xe_hot_put)
    }
    let t0 = imp_now_us();
    let h = x4_h;
    let n = xpp_n;
    if n < h || n > PR_MAXTX {
        exit(X4_HALT);
    }
    if x4_early != 0 {
        // x4_leave posted it in the last round: the block it named is this one
        if x4_early != n {
            exit(X4_HALT);
        }
        x4_n_gen = wadd(x4_n_gen, n - h);
        return t0;
    }
    if x4_fin == 0 || n != h {
        if x4_fin == 1 {
            exit(X4_HALT);            // (never: n == h when the HOT post ended the block)
        }
        let ng = n - h;
        let sk = imp_skip_m();
        let cut = imp_b_cut;
        let j = h;
        let k = 0;
        while k < cut && k < IMP_MAX_TX && j < n fuel IMP_MAX_TX {
            if load8(sk + k) == 0 {
                store64(x4_ref(j), (xpp_ref(j) & X3_U32) | (wadd(h, k) << 32));
                j = j + 1;
            }
            k = k + 1;
        }
        if j != n {
            exit(X4_HALT);
        }
        x4_wr(X4_C_N, n);
        x4_wr(X4_C_USED, imp_kept_used);
        x4_post(X4_OP_FIN);
        x4_n_gen = wadd(x4_n_gen, ng);
    }
    return t0;
}

// The wait for Z's answer to the block's last post, then its roots into the
// import's (after x3_after1, which runs while Z finishes): t0 is x4_fin's
// answer (0: nothing was posted, nothing to take).
fn x4_take(t0: X4Fin) -> u64 {
    if t0 == 0 {
        return 0;
    }
    let tw = imp_now_us();
    let e = x4_wait(x4_seq);
    if e != 0 {
        exit(X4_HALT);
    }
    xe_cp32(imp_b_rroot_m(), x4_c32(X4_C_RR));
    let bl = imp_bloom_m();
    let sb = mem_sl(x4_shm(), X4_SHB, X4_C_BL, 256);
    let i = 0;
    while i <= 248 fuel 32 {
        store64(bl + i, load64(bl + i) | load64(sb + i));
        i = i + 8;
    }
    let now = imp_now_us();
    x4_l_wus = wsub(now, tw);
    x4_l_zns = x4_rd(X4_C_ZNS);
    x4_n_wus = wadd(x4_n_wus, x4_l_wus);
    x4_n_zns = wadd(x4_n_zns, x4_l_zns);
    x4_n_blk = wadd(x4_n_blk, 1);
    x4_n_hot = wadd(x4_n_hot, x4_h);
    x4_tk = 1;
    return 0;
}

// With TL_XE4_TXR=1, after the seal: Z's transactions root is the seal's.
@span(txr, 32) fn x4_sealed(ok: u64, txr: u64) -> u64 {
    let tk = x4_tk;
    x4_tk = 0;
    if xe_x4 == 1 && ok == 1 && tk == 1 && x4_txr == 1 && x4_seq != 0 && x4_rd(X4_C_DONE) == x4_seq && x4_rd(X4_C_ERR) == 0 && x4_rd(X4_C_TXR) == 1 {
        if xe_eq32(txr, x4_c32(X4_C_TR)) == 0 {
            exit(X4_HALT);
        }
    }
    return 0;
}

// ---- the ring and seen table, exact in xe's arenas (stage 2) -------------------------

// 1 when xe's ring and seen table are exact (TL_XE=4): every ring slot held
// in this epoch (x3_hln counts them, once each), so every live seen entry
// has a cell. A live entry belongs to the hash some slot last inserted;
// when that slot was held (read: its hash's seen value read and a cell put
// when nonzero; or written by the kernel or x3_ring_sync, which put the
// inserted hash's cell) the entry got its cell, and after that it changes
// only by an insert (a cell put or renamed) or an eviction (the cell
// deleted). So x3_ring_need's three reads a transaction (its slot, the
// evicted hash's seen entry, its own seen entry) answer nothing new: a
// slot is held, a hash with no cell has seen value 0. A drop (x3_drop: a
// new epoch, x3_hln 0) falls back to the on-demand reads until every slot
// is held again (one wrap of the ring).
@total fn x4_covered() -> u64 {
    if xe_x4 == 1 && (x3_hln >= XE_RN || (tcx_x4() == 2 && x4_loaded == 1)) {
        return 1;
    }
    return 0;
}

// x3_ring_need's answer when covered: every candidate kept (a live replay
// has a cell, which the kernel refuses), no read, and no key left for
// x3_keys to reuse (x3_rkp, x3_okp: it hashes the slots' and evicted
// hashes' keys itself).
fn x4_ring_skip(nc: u64) -> u64 {
    let j = 0;
    while j < nc && j < PR_MAXTX fuel PR_MAXTX {
        x3_rkp[j] = 0;
        x3_okp[j] = 0;
        j = j + 1;
    }
    x4_n_cov = wadd(x4_n_cov, 1);
    return nc;
}

// Once, at TL_XE=4's first hot segment on the in-memory node (a backend
// that does not batch its reads: xn_pf_on 0; over disk3 the whole ring is
// tens of seconds, so the reads stay on demand): every ring slot and its
// hash's seen value read into the arenas (x3_ring_sync over the whole ring
// from the kernel's pointer, oldest first), which makes them exact
// (x4_covered). Its time is a one-time cost (x3_once_us), its reads apart
// from x3_rfill_n. 1 when the ring is covered.
fn x4_ring_load() -> u64 {
    x4_l_lus = 0;
    if xe_x4 == 0 || x4_loaded == 1 {
        return x4_covered();
    }
    x4_loaded = 1;
    x4_init();
    if xn_pf_on() == 1 || tcx_x4() == 2 {
        return x4_covered();
    }
    let p0 = load64(xe_misc() + XM_PTR);
    if p0 >= XE_RN {
        return 0;
    }
    let t0 = imp_now_us();
    let rn = x3_l_rfn;
    let ok = x3_ring_sync(p0, XE_RN);
    x4_n_lrd = wadd(x4_n_lrd, wsub(x3_l_rfn, rn));
    x3_l_rfn = rn;
    x4_l_lus = wsub(imp_now_us(), t0);
    x4_n_lus = wadd(x4_n_lus, x4_l_lus);
    if ok == 0 {
        return 0;
    }
    return x4_covered();
}

// " x4_blk=... x4_wait_us=... x4_z_ns=..." on the XP line (t 0: the last
// proposal's) or the builder's RESULT line (t 1: totals; x4_z_ns there a
// receipt).
fn x4_print(t: u64) -> u64 {
    if xe_x4 == 0 {
        return 0;
    }
    put(' '); put('x'); put('4'); put('_'); put('b'); put('l'); put('k'); put('=');
    put_num(x4_n_blk);
    put(' '); put('x'); put('4'); put('_'); put('g'); put('e'); put('n'); put('=');
    put_num(x4_n_gen);
    put(' '); put('x'); put('4'); put('_'); put('e'); put('a'); put('r'); put('l'); put('y'); put('=');
    put_num(x4_n_early);
    put(' '); put('x'); put('4'); put('_'); put('c'); put('o'); put('v'); put('=');
    put_num(x4_n_cov);
    put(' '); put('x'); put('4'); put('_'); put('l'); put('o'); put('a'); put('d'); put('_'); put('u'); put('s'); put('=');
    put_num(x4_n_lus);
    put(' '); put('x'); put('4'); put('_'); put('w'); put('a'); put('i'); put('t'); put('_'); put('u'); put('s'); put('=');
    if t == 1 {
        put_num(x4_n_wus);
    } else {
        put_num(x4_l_wus);
    }
    put(' '); put('x'); put('4'); put('_'); put('z'); put('_'); put('n'); put('s'); put('=');
    if t == 1 {
        put_num(xe_per(x4_n_zns, 1, wadd(x4_n_hot, x4_n_gen)));
    } else {
        put_num(x4_l_zns);
        // the next XP line's are its own proposal's (one with no hot
        // segment has none)
        x4_l_wus = 0;
        x4_l_zns = 0;
    }
    return 0;
}

// ---- Z ------------------------------------------------------------------------------

// Address a's bits as a topic word (its pad32), cached by account index i.
@span(a, 20) fn x4_abits(i: u64, a: u64) -> u64 {
    if i >= XI_MAX {
        let w0 = bufaddr(x4_w);
        store64(w0, 0);
        store64(w0 + 8, 0);
        store64(w0 + 16, 0);
        store64(w0 + 24, 0);
        xe_cp20(w0 + 12, a);
        return xsl_bits1(w0, 32);
    }
    let e = mem_sl(x4_bcm(), X4_BCB, wmul(i, 32), 32);
    let b = load64(e + 24);
    if b != 0 && load64(e) == load64(a) && load64(e + 8) == load64(a + 8) && load64(e + 12) == load64(a + 12) {
        return b;
    }
    let w = bufaddr(x4_w);
    store64(w, 0);
    store64(w + 8, 0);
    store64(w + 16, 0);
    store64(w + 24, 0);
    xe_cp20(w + 12, a);
    let m = xsl_bits1(w, 32);
    store64(e, load64(a));
    store64(e + 8, load64(a + 8));
    store64(e + 12, load64(a + 12));
    store64(e + 24, m);
    return m;
}

// The block facts' bits: each token column's address (as a log address) and
// the fee manager's (as a topic word), hashed again only when they change.
fn x4_zfacts() -> u64 {
    let t = 0;
    while t < XE_NTOK fuel XE_NTOK {
        let a = x4_c32(X4_C_TOK + 32 * t);
        let c = mem_sl(bufaddr(x4_tad), 128, 32 * t, 32);
        if x4_tbits[t] == 0 || xe_eq32(a, c) == 0 {
            xe_cp32(c, a);
            x4_tbits[t] = xsl_bits1(mem_sl(a, 32, 0, 20), 20);
        }
        t = t + 1;
    }
    let f = x4_c32(X4_C_FM);
    if x4_fmbits == 0 || xe_eq32(f, bufaddr(x4_fmad)) == 0 {
        xe_cp32(bufaddr(x4_fmad), f);
        let w = bufaddr(x4_w);
        store64(w, 0);
        store64(w + 8, 0);
        store64(w + 16, 0);
        store64(w + 24, 0);
        xe_cp20(w + 12, f);
        x4_fmbits = xsl_bits1(w, 32);
    }
    return 0;
}

// The bytes of v (1..8) big-endian.
@total fn x4_blen(v: u64) -> u64 {
    let n = 0;
    let x = v;
    while x != 0 && n < 8 fuel 8 {
        n = n + 1;
        x = x >> 8;
    }
    return n;
}

// v's n low bytes big-endian at d.
@span(d, n) @pre(n <= 8) fn x4_be(d: u64, v: u64, n: u64) -> u64 {
    if n == 0 {
        return 0;
    }
    let x = xsl_bswap(v) >> (8 * (8 - n));
    let i = 0;
    while i < n fuel 8 {
        store8(d + i, x & 255);
        x = x >> 8;
        i = i + 1;
    }
    return 0;
}

// An RLP integer (0x80 for 0, the byte below 128, else 0x80 + its length
// and its bytes) at d: its length.
@span(d, 9) fn x4_rlpu(d: u64, v: u64) -> u64 {
    if v == 0 {
        store8(d, 0x80);
        return 1;
    }
    if v < 128 {
        store8(d, v);
        return 1;
    }
    let n = x4_blen(v);
    store8(d, 0x80 + n);
    x4_be(mem_sl(d, 9, 1, 8), v, n);
    return 1 + n;
}

// Hot receipt k (record r of ref rf, gas used g, cumulative gas cum) at
// offset o of the value buffer, its log list also to the kept logs at
// koff, its bloom ORed into x4_zhbl: its length, 0 when refused.
@span(r, XR_SZ) fn x4_zhot(k: u64, r: u64, rf: u64, g: u64, cum: u64, o: u64, koff: u64) -> u64 {
    let fl = xr_flags(r);
    let kind = (fl >> XR_K_SHIFT) & 15;
    let cd = (fl >> XR_CD_SHIFT) & 4095;
    let tok = xr_token_col(r);
    let ftk = xr_fee_col(r);
    if tok >= XE_NTOK || ftk >= XE_NTOK || (kind != XR_K_TRANSFER && kind != XR_K_MEMO) {
        return 0;
    }
    let ism = 0;
    let ll = X4_LOGS - 3;
    let rl = xr_raw_len(r);
    if kind == XR_K_MEMO {
        if rl > XSV_RAWC || cd > rl || rl - cd < 100 {
            return 0;
        }
        ism = 1;
        ll = X4_LOGM - 3;
    }
    // the fee: xe_res_fee's
    let fee = 0;
    if x4_rd(X4_C_FEE) == 1 {
        let maxf = load64(r + XR_MAXFEE);
        let prio = load64(r + XR_PRIO);
        let bf = x4_rd(X4_C_BF);
        let price = maxf;
        if prio <= maxf && bf <= maxf - prio {
            price = bf + prio;
        }
        fee = xe_spend(g, price);
        if fee == XE_U64 {
            fee = 0;
        }
    }
    let cw = cum;
    if tcx_x4() == 1 && k == 0 {
        cw = wadd(cw, 1);
    }
    let cl = 1;
    if cw >= 128 {
        cl = 1 + x4_blen(cw);
    }
    let len = 267 + cl + ll;
    if o > X4_VB || len > X4_VB - o {
        return 0;
    }
    let v = mem_sl(x4_vbm(), X4_VB, o, len);
    let pay = len - 4;
    let h4 = mem_sl(v, len, 0, 5);
    store8(h4, 0x76);
    store8(h4 + 1, 0xf9);
    store8(h4 + 2, (pay >> 8) & 255);
    store8(h4 + 3, pay & 255);
    store8(h4 + 4, 1);
    x4_rlpu(mem_sl(v, len, 5, 9), cw);
    let ql = 262 + ll;
    let q = mem_sl(v, len, 5 + cl, ql);
    let bh = mem_sl(q, ql, 0, 3);
    store8(bh, 0xb9);
    store8(bh + 1, 1);
    store8(bh + 2, 0);
    let bl = mem_sl(q, ql, 3, 256);
    xsl_bzero(bl);
    let snd = mem_sl(r, XR_SZ, XR_SENDER, 20);
    let rcp = mem_sl(r, XR_SZ, XR_TO, 20);
    let sb = x4_abits(xr_sender_idx(r), snd);
    let rb = x4_abits(xr_recip_idx(r), rcp);
    xsl_bits4(bl, x4_tbits[tok], xsl_m_t, sb, rb);
    if ism == 1 {
        xsl_bits(bl, xsl_m_mt);
        xsl_bits(bl, xsl_bits1(mem_sl(xe_src_raw(rf, rl), rl, cd + 68, 32), 32));
    }
    xsl_bits4(bl, x4_tbits[ftk], xsl_m_t, sb, x4_fmbits);
    xsl_bor(bufaddr(x4_zhbl), bl);
    let lh = mem_sl(q, ql, 259, 3);
    store8(lh, 0xf9);
    store8(lh + 1, (ll >> 8) & 255);
    store8(lh + 2, ll & 255);
    let ta = mem_sl(x4_c32(X4_C_TOK + 32 * tok), 32, 0, 20);
    let fa = mem_sl(x4_c32(X4_C_TOK + 32 * ftk), 32, 0, 20);
    let fm = mem_sl(x4_c32(X4_C_FM), 32, 0, 20);
    let hi = load64(r + XR_AMT + 8);
    let lo = load64(r + XR_AMT);
    let p = 262;
    xsl_log(mem_sl(q, ql, p, XSL_LOG), ta, snd, rcp, hi, lo);
    p = p + XSL_LOG;
    if ism == 1 {
        xsl_mlog(mem_sl(q, ql, p, XSL_MLOG), ta, snd, rcp, mem_sl(xe_src_raw(rf, rl), rl, cd + 68, 32), hi, lo);
        p = p + XSL_MLOG;
    }
    xsl_log(mem_sl(q, ql, p, XSL_LOG), fa, snd, fm, 0, fee);
    // the kept log list (its header and logs) for the RPC
    let kl = ll + 3;
    if koff <= IMP_KEPT_CAP && kl <= IMP_KEPT_CAP - koff {
        xsl_vcopy(mem_sl(imp_kept_logs_m(), IMP_KEPT_CAP, koff, kl), mem_sl(q, ql, 259, kl), kl);
    }
    return len;
}

// General receipt k (its kept row: status, cumulative gas, its log list of
// ll bytes at the kept logs' offset lo; type byte typ, 256 legacy) at
// offset o: its length, 0 when refused.
fn x4_zgen(typ: u64, st: u64, cum: u64, lo: u64, ll: u64, o: u64) -> u64 {
    if ll == 0 || lo > IMP_KEPT_CAP || ll > IMP_KEPT_CAP - lo || ll > 1048000 || st > 1 {
        return 0;
    }
    let logs = mem_sl(imp_kept_logs_m(), IMP_KEPT_CAP, lo, ll);
    let cl = 1;
    if cum >= 128 {
        cl = 1 + x4_blen(cum);
    }
    let pl = 1 + cl + 259 + ll;
    let lb = x4_blen(pl);
    if lb == 0 || lb > 8 {
        return 0;
    }
    let hl = 1 + lb;
    let tl = 0;
    if typ < 256 {
        tl = 1;
    }
    let len = tl + hl + pl;
    if o > X4_VB || len > X4_VB - o {
        return 0;
    }
    let v = mem_sl(x4_vbm(), X4_VB, o, len);
    let p = 0;
    if tl == 1 {
        store8(v, typ & 255);
        p = 1;
    }
    store8(v + p, (0xf7 + lb) & 255);
    x4_be(mem_sl(v, len, p + 1, lb), pl, lb);
    p = p + hl;
    let s = 1;
    if st == 0 {
        s = 0x80;
    }
    store8(mem_sl(v, len, p, 1), s);
    p = p + 1;
    x4_rlpu(mem_sl(v, len, p, 9), cum);
    p = p + cl;
    let bh = mem_sl(v, len, p, 259);
    store8(bh, 0xb9);
    store8(bh + 1, 1);
    store8(bh + 2, 0);
    let bl = mem_sl(bh, 259, 3, 256);
    xsl_bzero(bl);
    if imp_logs_bloom(bl, logs, ll) != 0 {
        return 0;
    }
    p = p + 259;
    xsl_vcopy(mem_sl(v, len, p, ll), logs, ll);
    return len;
}

// Z's answer to one request.
@run(report) fn x4_zserve() -> u64 {
    let t0 = xo_now();
    let op = x4_rd(X4_C_OP);
    let blk = x4_rd(X4_C_BLK);
    if (op & X4_OP_FIN) != 0 && x4_zblk != blk {
        // a FIN posted before Z read the block's HOT (L posts the FIN without
        // waiting): the HOT's payload is still there (a FIN writes only the
        // general positions, n and the kept bytes), so both are built now
        op = op | X4_OP_HOT;
    }
    let h = x4_rd(X4_C_H);
    let n = x4_rd(X4_C_N);
    let e = 0;
    let built = 0;
    if h > PR_MAXTX || n > PR_MAXTX || h > n {
        e = X4_E_SHAPE;
    }
    if e == 0 && (op & X4_OP_HOT) != 0 {
        x4_zfacts();
        xsl_bzero(bufaddr(x4_zhbl));
        let kept = imp_kept_m();
        let o = 0;
        let cum = 0;
        let k = 0;
        while k < h && k < PR_MAXTX && e == 0 fuel PR_MAXTX {
            let w = load64(x4_ref(k));
            let rf = w & X3_U32;
            let g = w >> 32;
            cum = wadd(cum, g);
            let r = xe_src_rec(rf);
            let koff = load64(mem_sl(kept, IMP_KEPT_REC, k * 32 + 24, 8));
            let len = x4_zhot(k, r, rf, g, cum, o, koff);
            if len == 0 {
                e = X4_E_SHAPE;
            } else {
                x4_zvo[k] = o;
                x4_zvl[k] = len;
                o = wadd(o, len);
                built = wadd(built, 1);
            }
            k = k + 1;
        }
        x4_zblk = blk;
        x4_zh = h;
        x4_zoff = o;
    }
    if e == 0 && (op & X4_OP_FIN) != 0 {
        if x4_zblk != blk || x4_zh != h {
            e = X4_E_BLK;
        }
        // the hot values (again: a transactions root since put the raw bytes)
        let k0 = 0;
        while k0 < h && k0 < PR_MAXTX && e == 0 fuel PR_MAXTX {
            let vo = x4_zvo[k0];
            let vl = x4_zvl[k0];
            if vo > X4_VB || vl > X4_VB - vo {
                e = X4_E_BUF;
            } else {
                xsl_val(k0, mem_sl(x4_vbm(), X4_VB, vo, vl), vl);
            }
            k0 = k0 + 1;
        }
        let kept = imp_kept_m();
        let used = x4_rd(X4_C_USED);
        let o = x4_zoff;
        let k = h;
        while k < n && k < PR_MAXTX && e == 0 fuel PR_MAXTX {
            let w = load64(x4_ref(k));
            let rf = w & X3_U32;
            let row = w >> 32;
            let end = used;
            if k + 1 < n && k + 1 < PR_MAXTX {
                let nw = load64(x4_ref(k + 1));
                if (nw >> 32) < IMP_MAX_TX {
                    end = load64(mem_sl(kept, IMP_KEPT_REC, (nw >> 32) * 32 + 24, 8));
                }
            }
            if row >= IMP_MAX_TX {
                e = X4_E_ROW;
            } else {
                let rr = mem_sl(kept, IMP_KEPT_REC, row * 32, 32);
                let lo = load64(rr + 24);
                let ll = wsub(end, lo);
                if end < lo {
                    ll = 0;
                }
                let rec = xe_src_rec(rf);
                let rl = xr_raw_len(rec);
                let typ = 256;
                if rl > 0 && rl <= XSV_RAWC {
                    let b0 = load8(xe_src_raw(rf, rl));
                    if b0 < 128 {
                        typ = b0;
                    }
                }
                let len = x4_zgen(typ, load64(rr), load64(rr + 8), lo, ll, o);
                if len == 0 {
                    e = X4_E_ROW;
                } else {
                    xsl_val(k, mem_sl(x4_vbm(), X4_VB, o, len), len);
                    o = wadd(o, len);
                    built = wadd(built, 1);
                }
            }
            k = k + 1;
        }
        if e == 0 {
            if xsl_root(n, x4_c32(X4_C_RR)) != 0 {
                e = X4_E_ROOT;
            }
        }
        if e == 0 && x4_rd(X4_C_TXR) == 1 {
            let j = 0;
            while j < n && j < PR_MAXTX fuel PR_MAXTX {
                let rf2 = load64(x4_ref(j)) & X3_U32;
                let rec2 = xe_src_rec(rf2);
                let rl2 = xr_raw_len(rec2);
                if rl2 == 0 || rl2 > XSV_RAWC {
                    e = X4_E_SHAPE;
                } else {
                    xsl_val(j, xe_src_raw(rf2, rl2), rl2);
                }
                j = j + 1;
            }
            if e == 0 && xsl_root(n, x4_c32(X4_C_TR)) != 0 {
                e = X4_E_ROOT;
            }
        }
        rlp_copy(mem_sl(x4_shm(), X4_SHB, X4_C_BL, 256), bufaddr(x4_zhbl), 256);
    }
    x4_wr(X4_C_ERR, e);
    x4_wr(X4_C_ZN, built);
    x4_wr(X4_C_ZNS, wsub(xo_now(), t0));
    return e;
}

// Z's loop: wait for a request, answer it, wake L; exits on X4_STOP. It
// dies with L.
fn x4_zmain(ppid: u64) -> u64 {
    xo_pdeath(ppid);
    // L's bloom cache (node/import.tl imp_bm, 10 MiB) may be inside a
    // mapping Z forked without (fork_skip lists the kernel's merged
    // mappings): Z's blooms hash without it
    imp_bm_skip = 1;
    keccak_use_jit();
    xsl_init(bufaddr(x4_zero));
    if x4_vb == 0 {
        x4_vb = xo_map(X4_VB, XO_PRIV);
    }
    if x4_bc == 0 {
        x4_bc = xo_map(X4_BCB, XO_PRIV);
    }
    if xm_base != 0 {
        // admission's records and raw bytes, the only region of xe's plan Z
        // reads (TL_XE_SRC=1), into its page tables before its first block
        xm_attach(1 << XM_R_RECS);
    }
    let sh = x4_shm();
    let last = 0;
    let it = 0;
    while it < 18446744073709551615 fuel 18446744073709551615 {
        it = it + 1;
        let q = load64(mem_sl(sh, X4_SHB, X4_C_REQ, 8));
        if q == last {
            xo_wait(mem_sl(sh, X4_SHB, X4_C_REQ, 8), q, 100000000);
        } else if q == X4_STOP {
            xo_exit(0);
        } else {
            let lag = x4_rd(X4_C_LAG);
            if lag != 0 && lag <= 1000000 {
                xo_wait(mem_sl(sh, X4_SHB, X4_C_NAP, 8), 0, lag * 1000);
            }
            // the latest request (a FIN may have followed its block's HOT)
            let q2 = load64(mem_sl(sh, X4_SHB, X4_C_REQ, 8));
            if q2 == X4_STOP {
                xo_exit(0);
            }
            x4_zserve();
            store64(mem_sl(sh, X4_SHB, X4_C_DONE, 8), q2);
            xo_wake(mem_sl(sh, X4_SHB, X4_C_DONE, 8), 1);
            last = q2;
        }
    }
    return 0;
}
unitless x4_rd.off "a byte offset into the control page, left u64: callers pass constants and tl0c's inliner folds a constant argument only into a parameter spelled u64 (tl0c/gen.tl il_pu64), so a unit here changes the node ELF";
unitless x4_wr.off "a byte offset into the control page, left u64: callers pass constants and tl0c's inliner folds a constant argument only into a parameter spelled u64 (tl0c/gen.tl il_pu64), so a unit here changes the node ELF";
unitless x4_c32.off "a byte offset into the control page, left u64: callers pass constants and tl0c's inliner folds a constant argument only into a parameter spelled u64 (tl0c/gen.tl il_pu64), so a unit here changes the node ELF";
