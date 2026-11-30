// Live follower driver (node lane). Built like drivers/node_import.tl (rt,
// hex, crypto, rlp, codec, tempo, sig, vectors, sighash, iface, hooks,
// tries, import.tl) plus sources.sh's FINS (FIN=1) and node/follow.tl, by
// scripts/node-follow/build.sh.
//
// Reads node/fetch.sh vector lines (C / B / T / F / A / S / R) as a stream
// from scripts/node-follow/fetch-live.sh, imports each block as soon as its
// R line arrives, keeps the parent between blocks (imp_advance), and prints
// one line per block:
//
//   blk <number> <hash> txs=<n> link=<ok|anchor|reorg:<depth>|gap:<missed>|orphan>
//       hdr=.. body=.. txroot=.. senders=.. exec=.. gas=.. rcpt=.. bloom=..
//       state=.. fin=.. code=<first failing stage or unavailable hook>
//       us=<import us> lag_ms=<now - block timestamp>
//
// each verdict ok / bad / na (not reached or the hook is a stub). A block
// whose parent hash is a recent block other than the last one (the fetcher
// re-sending from a common ancestor after a reorg) is linked to that block
// from the ring in node/follow.tl; a block past a hole re-anchors (gap).
// fin: the block's finalization certificate (a "Z <hex>" line before its R
// line, from consensus_getFinalization) verified by node/fin.tl: it must
// be a commonware simplex Finalization of this block's hash, in epoch
// number / epoch length (E line; 21600 on presto), with a round above the
// last verified one, and both BLS12-381 threshold signatures (the vote
// under TEMPO_FINALIZE, the VRF seed under TEMPO_SEED) must verify against
// the epoch's network identity. fin=ok: verified; bad: any of that fails;
// na: no certificate, or no identity known for its epoch (and, once the
// stream carries certificates, no descendant's proof either; see below).
// Finalized through a descendant: a commonware finalization finalizes every
// ancestor of its block, and tempo has no certificate of its own for a
// height finalized that way. Once a K or Z line came (fin mode), a block
// whose certificate is missing or unverifiable (no identity) is held:
// its blk line is not printed and it is not counted, up to PEND_MAX blocks
// (the oldest past that is given up: fin=na). A later block D whose own
// certificate verifies finalizes every held block when each block from the
// first held one to D linked to the one before it (link=ok, or reorg onto
// a block of that chain): the held lines print, with fin=desc, before D's
// (so blk lines keep their order), followed by
//   fin_proof first=<n> last=<n> n=<blocks> by=<D> result=ok
// The run is given up (its lines print with fin=na, and the fin_proof line
// says why) when a block does not link (anchor, gap, orphan, undecodable:
// result=unlinked), at EOF or a Q stop (eof / stop), and past PEND_MAX
// (cap). A reorg drops the held blocks it replaces (no blk line; counted
// fin_na; result=reorg). A bad certificate on D (fin=bad) finalizes
// nothing: the run stays held for a later certificate (result=bad_cert).
// A held boundary block's outcome is learned at once only when its
// identity is the current epoch's (a reshare); a new identity waits until
// the block is finalized through a descendant (fin_identity <n> deferred),
// so a later epoch's certificate finalizes earlier-epoch blocks only over
// the boundary block's chain and an identity already trusted. Snapshots
// are written only while nothing is held (one due meanwhile is written
// after the run is finalized).
// Identities: a "K <extra data hex>" line (scripts/node-follow/fetch-live.sh
// sends the outcome of the boundary block before the first block's epoch)
// and the extra data of every boundary block (the last of an epoch, whose
// OnchainDkgOutcome gives the next epoch's identity) once that block
// imported with its hash matching and fin not bad; on presto, tempo's
// mainnet network identity (from epoch 2042) when none is known. Each
// learned outcome prints
//   fin_identity <at block|0 for K> epoch=<e> kind=<new|reshare|full|bad>
// (reshare: same identity as epoch e - 1; full: a new one).
// "Y <path> [<offset> <count> [<senders> [<ahead> [<tail>]]]]" imports every
// block of a file of
// concatenated block RLPs (the file tempo import takes) as R lines alone
// would bring them, or count blocks from byte offset (exit 42 when the file
// cannot be opened, ends inside a block or before count blocks, or holds a
// non-list; senders: "Y senders" below; tail > 0: the file may still be
// growing, as when a fetch appends to it while this imports: at its end
// the reader and the sender workers wait for more bytes, and the file ends
// once it has not grown for tail seconds). A snapshot written while a Y file imports gives yoff=, the
// offset of the next block: scripts/node-replay/bench-par.sh runs one
// follower per chunk of the file, each from the snapshot before it.
// Snapshots (node/snap.tl, full-state builds): "P <every> <path> [keep]"
// writes one (keep 1: to <path>.<number>, each kept) after every block
// number divisible by every and at EOF (and, with
// Q's stop, the parent of the first bad block when that block committed
// nothing), atomically, while every block was all ok; "U <path>" loads one
// instead of the genesis, checks its state root (snapshot_root=ok|bad,
// exit 9 on bad) and links the next R line to its block.
// Every SUMMARY_EVERY blocks and at EOF a summary line gives the counts,
// blocks/s over wall time and the mean import time and lag (in replay mode
// over one block in TIME_EVERY), then fin_bad,
// fin_na, the mean and largest certificate verification time (fin_us_avg,
// fin_us_max; included in us=), fin_desc (finalized through a descendant)
// and fin_pend (held now), the payment lane classification of every
// executed tx (pay, nonpay, sys), the T15 boundary DKG outcomes compared
// (dkg_checked) and the epoch boundary blocks whose state root matched
// (boundary_ok: the CurrentCommittee system call wrote what the chain did),
// the header gas_used summed over executed blocks (gas_used) and that gas
// over wall time (mgas_per_s_x100), and with the JSON-RPC on, the oldest
// block it keeps (rpc_oldest) and can trace (trace_oldest), the blocks and
// bytes of the trace capture ring (trace_blocks, trace_bytes), its code
// table's bytes (trace_code_bytes) and the blocks and bytes of the block
// ring (rpc_blocks, rpc_bytes).

const SUMMARY_EVERY = 100;
const PEND_MAX = 1048576 - TL_WASM * (1048576 - 4096);      // (4096 in wasm) blocks held for a descendant's proof (a catch-up over the
                               // devp2p network, which certifies only the tip: about 6 mainnet days)
const PEND_BYTES = 536870912 - TL_WASM * (536870912 - 4194304);  // their blk lines (pages touched as used; 4 MiB in wasm)

var clbl: [u8; 512] = "ok millis shared_gas general_gas extra gas_used gas_limit_max base_fee_missing difficulty nonce ommers_hash wd_root_missing blob_fields parent_hash number gas_limit_delta gas_limit_min base_fee excess_blob timestamp ommers_body tx_root wd_root tx_invalid gas_sum receipts_root bloom state_root sender system_tx subblock_tx genesis genesis_state incentive_gas dkg_outcome beneficiary tx_gas_limit ";
var ulbl: [u8; 128] = "x u_sender u_state u_exec u_trie u_state_root u_cap ";
var fw: [u8; 512] = "blk txs link hdr body txroot senders exec gas rcpt bloom state code us lag_ms ok bad na reorg gap anchor orphan decode_fail summary blocks hash_ok linked executed gas_ok rcpt_ok bloom_ok state_ok all_ok reorgs gaps wall_ms blocks_per_s_x100 import_us_avg lag_ms_avg txs_total exec_with_txs first last fin fin_ok fin_bad fin_na fin_us_avg fin_us_max fin_identity epoch kind new reshare full genesis pay nonpay sys dkg_checked boundary_ok gas_used mgas_per_s_x100 deferred_root state_deferred root_every ";
var fw2: [u8; 512] = "pend desc fin_desc fin_pend fin_proof by result bad_cert unlinked cap eof stop deferred n senders hinted rpc_oldest trace_oldest trace_blocks trace_bytes trace_code_bytes rpc_blocks rpc_bytes rwp_gens rwp_warm_us rwp_fork_us rwp_fork_max_us memo_hits memo_puts ";

var n_blocks: u64;
var n_hash_ok: u64;
var n_linked: u64;
var n_hdr_ok: u64;
var n_body_ok: u64;
var n_exec: u64;
var n_exec_tx: u64;
var n_gas_ok: u64;
var n_rcpt_ok: u64;
var n_bloom_ok: u64;
var n_state_ok: u64;
var n_reorg: u64;
var n_gap: u64;
var n_txs: u64;
var n_state_def: u64;  // blocks committed with their state root deferred (Q's root every)
var n_gas: u64;        // header gas_used summed over executed blocks
var t_first: u64;
var t_last: u64;
var sum_us: u64;
var sum_lag: u64;
var n_timed: u64;      // blocks whose import was timed (sum_us, sum_lag)
const TIME_EVERY = 64;
var b_first: u64;
var b_last: u64;
var pa: [u8; 64];      // A/S/G line operands
var pb: [u8; 64];
var pc: [u8; 1048576]; // A/S/W/M line code or value bytes
var fin: [u8; 4096];   // certificate bytes
var fin_len: u64;
var have_fin: u64;
var epoch_len: u64;
var n_fin_ok: u64;
var n_fin_bad: u64;
var n_fin_na: u64;
var fin_us: u64;
var fin_us_max: u64;
var kx: [u8; 65536];   // K line extra data
var quiet: u64;        // Q line: print blk lines only for blocks not all ok
var stop_bad: u64;     // Q line: exit 7 after the first block not all ok
var sum_every: u64;    // blocks between summaries (Q line; SUMMARY_EVERY)
var have_b: u64;       // a B line came since the last R line
var g_extra: [u8; 65536]; // G line extra data
var g_bad: u64;        // block 0 failed its genesis checks
var n_genesis_ok: u64; // block 0 matched the chainspec genesis and its alloc root
var n_bnd_ok: u64;     // executed epoch boundary blocks (DKG check, CurrentCommittee call) with the state root matched
var snap_on: u64;      // P line: snapshots enabled
var snap_every: u64;   // P line: a snapshot after every block number divisible by it (0: at EOF only)
var snap_bad: u64;     // a block was not all ok: no more snapshots
var snap_last: u64;    // block of the last snapshot written or loaded (none: 2^64 - 1,
                       // so a P line over the genesis alone writes block 0's)
var snap_base: u64;    // P keep 2: deltas every snap_every blocks past this one (the U load)
const PAR_MAX = 64;    // X lines: chunks forked
var par_pid: [u64; PAR_MAX];
@capacity(PAR_MAX, fatal) var par_n: u64;
var par_t0: u64;
var par_log: [u8; 4096]; // an X line's log path
var fin_mode: u64;     // a K or Z line came: hold blocks without a verified certificate
@capacity(PEND_MAX, drop) var pend_n: u64;       // held blocks (a run, oldest first)
var pend_num: [u64; PEND_MAX];
var pend_off: [u64; PEND_MAX];   // its blk line in pend_buf
var pend_len: [u64; PEND_MAX];
var pend_vp: [u64; PEND_MAX];    // offset of its "pend" fin verdict in the line
var pend_show: [u64; PEND_MAX];  // print the line when finalized (not quiet-and-all-ok)
var pend_buf: [u8; PEND_BYTES]; // their blk lines
var pend_used: u64;
var linebuf: [u8; OUT_CAP]; // the current block's blk line
var n_fin_desc: u64;
var snap_due: u64;     // a periodic snapshot fell due while blocks were held
var bnd_have: u64;     // a held boundary block's outcome, learned once it is finalized
var bnd_num: u64;
var bnd_len: u64;
var bnd_x: [u8; 65536];
var rep_unlink: u64;   // this block broke the held run's chain
var rep_drop_n: u64;   // held blocks a reorg dropped at this block
var rep_drop_first: u64;
var rep_drop_last: u64;
// Scratch: the raw block (an R or N line's, a Y file's), the expected block
// hash (B line), hash outputs and a T line's tx hash (read and dropped).
var fl_raw: [u8; RAW_CAP];
var fl_bh: [u8; 64];
var fl_tmp: [u8; 64];
var fl_tx: [u8; 32];


// The state root's verdict and the summary's all ok count, as types
// (docs/TYPESTATE.md): a block counts all ok only through fol_all_ok,
// which takes a RootOk that only fol_root_ok makes, from the error code
// imp_execute (or imp_genesis) gave the block, 0 when its state root was
// compared with the header's and did not match. n_all_ok is a unit only
// fol_all_ok makes, so a count written anywhere else is 115 and a verdict
// passed on unchecked is 116 (bugrev/allok_root_mismatch).
sealed RootOk = fol_root_ok;
unit AllOkN = fol_all_ok;
var n_all_ok: AllOkN;              // blocks counted all ok (fol_all_ok only)
var n_all_ok_off: u64;             // taken back: counted before a pipelined verifier's reset, or
                                   // shipped to the async verifier (D) and never checked

// RootOk for a block that left imp_execute with error code e: 1 unless its
// state root was compared and did not match (state=bad); a root deferred
// to a covering check or unavailable (state=na) is not refuted here.
fn fol_root_ok(e: u64) -> RootOk {
    if e == ImpErr.StateRoot {
        return 0;
    }
    return 1;
}

// One more block all ok, its root verdict r checked.
fn fol_all_ok(r: RootOk) -> u64 {
    n_all_ok = wadd(n_all_ok, 1);
    return 0;
}

// A deferred state root (Q's root every) that settled bad, as a linear
// token: fol_root_bad prints "deferred_root <num> bad" and stops
// snapshots, and its DefBad ends only in fol_all_off, which takes the block
// out of all_ok, so a bad verdict that leaves the block counted all ok is a
// dropped token (124, bugrev/allok_deferred_root). The block was counted
// when it ran (its root deferred, not refuted); it is the one the root
// stood for, the last block of its chunk.
session DefRoot {
    -> DefBad by fol_root_bad;
    DefBad -> by fol_all_off;
}
var def_bad: u64;                  // a deferred root settled bad here (exit 44 at EOF)

fn fol_root_bad(num: u64) -> DefBad {
    root_say(num, 0);
    return 1;
}

// The block a DefBad stands for leaves all_ok.
fn fol_all_off(b: DefBad) -> u64 {
    n_all_ok_off = wadd(n_all_ok_off, 1);
    return 0;
}

// The summary's all_ok: blocks counted, less those taken back.
fn all_ok_n() -> u64 {
    return wsub(n_all_ok, n_all_ok_off);
}

fn wch(which: u64, i: u64) -> u64 {
    if which == 0 {
        return clbl[i];
    }
    if which == 1 {
        if i >= 128 {
            return ' ';
        }
        return ulbl[i];
    }
    if which == 3 {
        return fw2[i];
    }
    return fw[i];
}

// Word k of table which, through pw_off (each table's word starts, filled
// on first use; a word past the table's text prints nothing).
const PW_MAX = 128;
var pw_off: [u64; 512];
var pw_n: [u64; 4];
var pw_ready: u64;

@total fn pw_len(which: u64) -> u64 {
    if which == 0 {
        return 512;
    }
    if which == 1 {
        return 128;
    }
    if which == 3 {
        return 512;
    }
    return 512;
}

fn pw_init() -> u64 {
    let which = 0;
    while which < 4 fuel 4 {
        let n = 0;
        let i = 0;
        let len = pw_len(which);
        let start = 1;
        while i < len && wch(which, i) != 0 fuel 512 {
            if start == 1 && n < PW_MAX {
                pw_off[which * PW_MAX + n] = i;
                n = n + 1;
            }
            start = 0;
            if wch(which, i) == ' ' {
                start = 1;
            }
            i = i + 1;
        }
        pw_n[which] = n;
        which = which + 1;
    }
    pw_ready = 1;
    return 0;
}

fn put_word(which: u64, k: u64) -> u64 {
    if pw_ready == 0 {
        pw_init();
    }
    if k >= pw_n[which] {
        return 0;
    }
    let i = pw_off[which * PW_MAX + k];
    let len = pw_len(which);
    while i < len && wch(which, i) != ' ' fuel 512 {
        put(wch(which, i));
        i = i + 1;
    }
    return 0;
}

fn w(k: u64) -> u64 {
    return put_word(2, k);
}

fn put_code(e: u64) -> u64 {
    if e > 100 && e < 107 {
        return put_word(1, e - 100);
    }
    if e >= E_COUNT {
        return put_num(e);
    }
    return put_word(0, e);
}

// " <word>=<verdict>": v 0 ok, 1 bad, 2 na.
fn verdict(k: u64, v: u64) -> u64 {
    put(' ');
    w(k);
    put('=');
    w(15 + v);
    return 0;
}

fn kv(k: u64, v: u64) -> u64 {
    put(' ');
    w(k);
    put('=');
    put_num(v);
    return 0;
}

fn w2(k: u64) -> u64 {
    return put_word(3, k);
}

fn kv2(k: u64, v: u64) -> u64 {
    put(' ');
    w2(k);
    put('=');
    put_num(v);
    return 0;
}

fn put_hash(a: u64) -> u64 {
    put('0');
    put('x');
    let i = 0;
    while i < 32 fuel 32 {
        let b = load8(a + i);
        put(hex_nib(b / 16));
        put(hex_nib(b % 16));
        i = i + 1;
    }
    return 0;
}

fn summary() -> u64 {
    w(23);
    kv(24, n_blocks);
    kv(41, b_first);
    kv(42, b_last);
    kv(25, n_hash_ok);
    kv(26, n_linked);
    kv(27, n_exec);
    kv(40, n_exec_tx);
    kv(28, n_gas_ok);
    kv(29, n_rcpt_ok);
    kv(30, n_bloom_ok);
    kv(31, n_state_ok);
    kv(32, all_ok_n());
    kv(33, n_reorg);
    kv(34, n_gap);
    kv(39, n_txs);
    kv(44, n_fin_ok);
    if quiet == 1 && n_blocks > 0 {
        t_last = fol_now_us();
    }
    let tf = t_first;
    let tl = t_last;
    let dt = wsub(tl, tf);
    kv(35, dt / 1000);
    if n_blocks > 1 && tl > tf && dt > 0 {
        kv(36, wmul(wsub(n_blocks, 1), 100000000) / dt);
    }
    if n_blocks > 0 {
        let nt = n_timed;
        if nt < 1 {
            nt = 1;
        }
        kv(37, sum_us / nt);
        kv(38, sum_lag / nt);
    }
    kv(45, n_fin_bad);
    kv(46, n_fin_na);
    let nf = wadd(n_fin_ok, n_fin_bad);
    if nf > 0 {
        kv(47, fin_us / nf);
        kv(48, fin_us_max);
    }
    kv2(2, n_fin_desc);
    kv2(3, pend_n);
    kv(56, imp_lane_pay);
    kv(57, imp_lane_nonpay);
    kv(58, imp_lane_sys);
    kv(59, imp_dkg_checked);
    kv(60, n_bnd_ok);
    kv(61, n_gas);
    if imp_root_every > 1 {
        kv(64, n_state_def);
        kv(65, imp_root_every);
    }
    if n_blocks > 1 && tl > tf && dt > 0 {
        // gas per wall microsecond is Mgas/s
        kv(62, wmul(n_gas, 100) / dt);
    }
    if rpc_on == 1 {
        // the JSON-RPC's window: the oldest block it keeps and the oldest
        // it can trace (node/rpc_trace_state.tl's capture ring)
        let ro = rs_oldest();
        if ro != RS_NONE {
            kv2(16, ro);
        }
        let to = tc_oldest();
        if to != RS_NONE {
            kv2(17, to);
        }
        kv2(18, tc_blocks());
        kv2(19, tc_used);
        kv2(20, tc_chp);
        kv2(21, rs_kept(0));
        kv2(22, rs_kept(1));
        if rwp_gens > 0 {
            // read worker generations: per generation the cache warm-up and
            // the forks (node/rpc_workers.tl), average and worst
            kv2(23, rwp_gens);
            kv2(24, rwp_warm_ns / rwp_gens / 1000);
            kv2(25, rwp_fork_ns / rwp_gens / 1000);
            kv2(26, rwp_fork_max / 1000);
            if rjm_mem != 0 {
                // answers the workers shared (node/rpc_memo.tl): found, kept
                kv2(27, rjm_sum(8));
                kv2(28, rjm_sum(16));
            }
        }
    }
    imp_px_summary();
    fpx_summary();
    pax_summary();
    imp_st_summary();
    put('\n');
    flush();
    return 0;
}

fn b2v(c: u64) -> u64 {
    if c {
        return 1;
    }
    return 0;
}

// 0 ok, 1 bad, 2 no certificate (or no identity) for this block.
fn fin_check(num: u64) -> u64 {
    if have_fin == 0 {
        return 2;
    }
    let t0 = fol_now_us();
    let fl = fin_len;
    let fc = mem_sl(bufaddr(fin), 4096, 0, fl);
    let v = nfin_verify(fc, fl, bufaddr(imp_hash), num, epoch_len);
    let dt = wsub(fol_now_us(), t0);
    fin_us = wadd(fin_us, dt);
    if dt > fin_us_max {
        fin_us_max = dt;
    }
    return v;
}

// Learns the outcome at a..a+n; prints its fin_identity line.
@span(a, n) fn fin_learn(at: u64, a: u64, n: u64) -> u64 {
    let r = nfin_learn(a, n);
    w(49);
    put(' ');
    put_num(at);
    if r != 0 {
        kv(50, nfin_o_epoch);
    }
    put(' ');
    w(51);
    put('=');
    if r == 0 {
        w(16);
    } else {
        w(51 + r);
    }
    put('\n');
    return 0;
}

// The bytes n at s to d (d <= s or the ranges apart), ascending.
@span(d, n, s, n) fn pend_copy(d: u64, s: u64, n: u64) -> u64 {
    let i = 0;
    while i < n && i < PEND_BYTES fuel PEND_BYTES {
        store8(d + i, load8(s + i));
        i = i + 1;
    }
    return 0;
}

// Held block k's blk line with its fin verdict as desc (desc 1) or na.
fn pend_put(k: u64, desc: u64) -> u64 {
    let n = pend_len[k];
    let a = mem_sl(bufaddr(pend_buf), PEND_BYTES, pend_off[k], n);
    let vp = pend_vp[k];
    let i = 0;
    while i < vp && i < n && i < OUT_CAP fuel OUT_CAP {
        put(load8(a + i));
        i = i + 1;
    }
    if desc == 1 {
        w2(1);
    } else {
        w(17);
    }
    i = wadd(vp, 4);
    while i < n && i < OUT_CAP fuel OUT_CAP {
        put(load8(a + i));
        i = i + 1;
    }
    return 0;
}

// "fin_proof first=.. last=.. n=.. by=.. result=<r>": r 0 ok, 100 + k the
// word fw k, else the word fw2 r.
fn proof_line(first: u64, last: u64, n: u64, by: u64, r: u64) -> u64 {
    w2(4);
    kv(41, first);
    kv(42, last);
    kv2(13, n);
    kv2(5, by);
    put(' ');
    w2(6);
    put('=');
    if r == 0 {
        w(15);
    } else if r >= 100 {
        w(r - 100);
    } else {
        w2(r);
    }
    put('\n');
    return 0;
}

// Releases the oldest m held blocks: finalized through block by's
// certificate (desc 1: fin=desc) or given up (fin=na) for reason r.
fn pend_release(m: u64, desc: u64, by: u64, r: u64) -> u64 {
    if m == 0 || m > pend_n {
        return 0;
    }
    let k = 0;
    while k < m fuel PEND_MAX {
        if desc == 1 {
            n_fin_desc = wadd(n_fin_desc, 1);
        } else {
            n_fin_na = wadd(n_fin_na, 1);
        }
        if pend_show[k] == 1 || desc == 0 {
            pend_put(k, desc);
        }
        k = k + 1;
    }
    let first = pend_num[0];
    let last = pend_num[m - 1];
    if bnd_have == 1 && bnd_num >= first && bnd_num <= last {
        if desc == 1 {
            let bl = bnd_len;
            let bx = mem_sl(bufaddr(bnd_x), 65536, 0, bl);
            fin_learn(bnd_num, bx, bl);
        }
        bnd_have = 0;
    }
    proof_line(first, last, m, by, r);
    let rest = pend_n - m;
    if rest == 0 || m >= PEND_MAX {
        pend_n = 0;
        pend_used = 0;
        return 0;
    }
    let base = pend_off[m];
    let keep = wsub(pend_used, base);
    let pb0 = bufaddr(pend_buf);
    let pd = mem_sl(pb0, PEND_BYTES, 0, keep);
    let ps = mem_sl(pb0, PEND_BYTES, base, keep);
    pend_copy(pd, ps, keep);
    pend_used = keep;
    k = 0;
    while k < rest fuel PEND_MAX {
        let j = k + m;
        if j >= PEND_MAX {
            break;
        }
        pend_num[k] = pend_num[j];
        pend_off[k] = wsub(pend_off[j], base);
        pend_len[k] = pend_len[j];
        pend_vp[k] = pend_vp[j];
        pend_show[k] = pend_show[j];
        k = k + 1;
    }
    pend_n = rest;
    return 0;
}

// Holds block num, its blk line in linebuf[0..n] with the "pend" verdict at
// vp; the oldest held blocks are given up while there is no room.
fn pend_add(num: u64, n: u64, vp: u64, show: u64) -> u64 {
    let st = 0;
    while st < PEND_MAX && (pend_n == PEND_MAX || wadd(pend_used, n) > PEND_BYTES) fuel PEND_MAX {
        st = st + 1;
        pend_release(1, 0, num, 9);
    }
    if pend_n >= PEND_MAX || wadd(pend_used, n) > PEND_BYTES {
        return 0;                            // never: releasing the oldest makes room
    }
    pend_num[pend_n] = num;
    pend_off[pend_n] = pend_used;
    pend_len[pend_n] = n;
    pend_vp[pend_n] = vp;
    pend_show[pend_n] = show;
    let pd = mem_sl(bufaddr(pend_buf), PEND_BYTES, pend_used, n);
    let ps = mem_sl(bufaddr(linebuf), OUT_CAP, 0, n);
    pend_copy(pd, ps, n);
    pend_used = wadd(pend_used, n);
    pend_n = pend_n + 1;
    return 0;
}

// A reorg replaced the blocks from num: forget the held ones among them.
fn pend_drop_from(num: u64) -> u64 {
    let k = 0;
    while k < pend_n && pend_num[k] < num fuel PEND_MAX {
        k = k + 1;
    }
    if k < pend_n {
        rep_drop_n = pend_n - k;
        rep_drop_first = pend_num[k];
        rep_drop_last = pend_num[pend_n - 1];
        n_fin_na = wadd(n_fin_na, rep_drop_n);
        pend_used = pend_off[k];
        pend_n = k;
    }
    if bnd_have == 1 && bnd_num >= num {
        bnd_have = 0;
    }
    return 0;
}

// 1 when the outcome at a..a+n in boundary block num is the next epoch's
// and keeps the current epoch's (trusted) identity: a reshare, safe to
// learn before the block is finalized.
@span(a, n) fn bnd_trusted(num: u64, a: u64, n: u64) -> u64 {
    if nfin_outcome(a, n) == 0 {
        return 0;
    }
    let el = epoch_len;
    if el < 1 {
        return 0;
    }
    let e = num / el;
    if nfin_o_epoch != wadd(e, 1) {
        return 0;
    }
    let id = nfin_identity(e);
    if id == 0 {
        return 0;
    }
    return nfin_eq(nfin_id96(id), nfin_oid(a, n), 96);
}

// "blk <number> <hash>"
fn line_head(num: u64) -> u64 {
    w(0);
    put(' ');
    put_num(num);
    put(' ');
    put_hash(bufaddr(fl_bh));
    return 0;
}

// After a deferred state root (Q's root every), the root of the state now
// (block num's) against block num's header, before a snapshot and at EOF:
// prints "deferred_root <num> ok|bad"; a bad one stops snapshots, takes
// block num out of all_ok (fol_all_off) and fails the run at EOF (exit
// 44). Returns 1 when the state's root is checked and matched (also when
// nothing was deferred).
fn root_settle(num: u64) -> u64 {
    if ta_on == 1 || ta_stale == 1 {
        // the executor's tries are stale once a block shipped (D line), also
        // after ta_finish: the verifier has the roots (#428)
        return 0;
    }
    if imp_root_deferred == 0 {
        return 1;
    }
    let ok = 0;
    @ignore("a root that cannot be computed reports not ok: ok stays 0") if state_root(bufaddr(fl_tmp)) == IfRes.Ok && mem_eq(bufaddr(fl_tmp), imp_p_sroot_m(), 32) == 1 {
        ok = 1;
    }
    imp_root_deferred = 0;
    if ok == 1 {
        root_say(num, 1);
        return 1;
    }
    let b = fol_root_bad(num);
    fol_all_off(b);
    def_bad = 1;
    return 0;
}

// "deferred_root <num> ok|bad"; a bad one stops snapshots.
fn root_say(num: u64, ok: u64) -> u64 {
    w(63);
    put(' ');
    put_num(num);
    put(' ');
    w(16 - ok);
    put('\n');
    if ok == 0 {
        snap_bad = 1;
    }
    return 0;
}

// EOF with the async root verifier (D line, or TL_PARX's): wait for it,
// print "async_root checked=<n> bad=<m> first_bad=<block>" and move its
// counts into the summary's, then settle the last block's root. The
// executor's tries stayed stale while the verifier ran (store/
// trie_async.tl ta_ship clears the dirty marks it ships), so its own root
// of the state now is not the state's: the verifier's verdict on the last
// block stands for it, and "deferred_root <num> bad" is printed only when
// that block's state root was the verifier's bad one. root_settle then
// refuses the stale tries itself (ta_stale), with no flag to clear here.
// A deferred root that settled bad (here or before a snapshot) takes its
// block out of all_ok. Returns 1 when the verifier found any bad block or
// a deferred root settled bad (exit 44).
fn root_eof() -> u64 {
    let ta_was = ta_on;
    let rq_was = imp_rq;
    if ta_finish() != 0 {
        snap_bad = 1;
    }
    if ta_was == 1 {
        // wall_ms runs to the last root checked, not the last block run
        t_last = fol_now_us();
        ta_say(0, ta_checked);
        ta_say(1, ta_bad);
        ta_say(2, ta_first_bad);
        ta_say(3, ta_wr_us);
        ta_say(4, ta_vbusy_us);
        ta_say(5, ta_vidle_us);
        ta_say(6, ta_rbusy_us);
        put('\n');
        // "root_par workers=<n> big=<split storage tries> root_us=<verifier
        // busy> idle_us=<waiting for blocks> max_us=<slowest block>"
        let rk = 0;
        while rk < 5 fuel 5 {
            rp_say(rk);
            rk = rk + 1;
        }
        put('\n');
        cr_report();
        n_state_ok = wadd(n_state_ok, ta_checked);
        n_state_def = wsub(n_state_def, ta_checked);
        if rq_was == 1 {
            n_rcpt_ok = wadd(n_rcpt_ok, ta_checked);
            n_bloom_ok = wadd(n_bloom_ok, ta_checked);
        }
        // a block whose root was not checked is not all ok; the last
        // block, when its root was the verifier's bad one, leaves through
        // its DefBad, the rest by count
        let off = wsub(ta_shipped, ta_checked);
        if imp_have_parent == 1 && imp_root_deferred == 1 && ta_bad == 1 && ta_first_bad == imp_p_number {
            if off != 0 {
                off = wsub(off, 1);
            }
            let b = fol_root_bad(imp_p_number);
            fol_all_off(b);
        }
        n_all_ok_off = wadd(n_all_ok_off, off);
    }
    if imp_have_parent == 1 {
        root_settle(imp_p_number);
    }
    if ta_was == 1 && ta_bad != 0 {
        return 1;
    }
    if def_bad == 1 {
        return 1;
    }
    return 0;
}

// "async_root checked=<n> bad=<m> first_bad=<block>", part k with value v
var ta_w: [u8; 96] = "async_root checked= bad= first_bad= wr_us= vbusy_us= vidle_us= rbusy_us= ";
var rp_w: [u8; 64] = "root_par workers= big= root_us= idle_us= max_us=";
fn rp_say(k: u64) -> u64 {
    let v = ta_nw;
    if k == 1 {
        v = ta_nbig;
    } else if k == 2 {
        v = ta_root_us;
    } else if k == 3 {
        v = ta_idle_us;
    } else if k == 4 {
        v = ta_max_us;
    }
    let i = 0;
    let n = 0;
    while i < 64 && n <= k fuel 64 {
        if rp_w[i] == '=' {
            n = wadd(n, 1);
        }
        i = i + 1;
    }
    let lo = 0;
    if i > 0 {
        lo = i - 1;
    }
    while lo > 0 && rp_w[lo - 1] != ' ' fuel 64 {
        lo = lo - 1;
    }
    if k == 0 {
        lo = 0;
    } else {
        put(' ');
    }
    while lo < i fuel 64 {
        put(rp_w[lo]);
        lo = lo + 1;
    }
    put_num(v);
    return 0;
}

fn ta_say(k: u64, v: u64) -> u64 {
    let i = 0;
    let lo = 0;
    let n = 0;
    while i < 96 && n < k fuel 96 {
        if ta_w[i] == '=' {
            n = n + 1;
            lo = i + 1;
        }
        i = i + 1;
    }
    i = lo;
    while i < 96 && ta_w[i] != '=' fuel 96 {
        put(ta_w[i]);
        i = i + 1;
    }
    put('=');
    put_num(v);
    return 0;
}

// ---- O: pipelined verification (a replay from the genesis or a snapshot) ----
// "O <every> <log prefix> [jobs]" before a Y line: this process executes the
// blocks with the state root deferred to every <every>-th block (Q's root
// every), and at each of those blocks, once its root checked ok, forks a
// verifier sharing that state copy on write, which replays the next <every>
// blocks with every state root, receipts root, bloom and gas checked into
// <prefix>.<block> and exits 0 when all of them were ok (45 when not). At
// most jobs (default 4) verifiers run at once; the executor waits for one
// to end before forking the next. After the file: "pipe verifiers=<n>
// failed=<m> wall_ms=<the Y line's start to the last exit>", exit 44 when
// any failed. Every block is checked once by a verifier, the executor
// checks the root of each <every>-th one, and a verifier's start state is
// the one whose root the executor checked.
var pipe_every: u64;
var pipe_jobs: u64;
var pipe_live: u64;
var pipe_n: u64;
var pipe_bad: u64;
var pipe_child: u64;
var pipe_t0: u64;
var pipe_log: [u8; 4096]; // the prefix, then .<block>
var pipe_st: [u8; 16];  // wait4 status
var pipe_plen: u64;
var pipe_w: [u8; 48] = "pipe verifiers failed wall_ms ";
fn pipe_word(k: u64) -> u64 {
    let i = 0;
    while i < 48 && k > 0 fuel 48 {
        if pipe_w[i] == ' ' {
            k = k - 1;
        }
        i = i + 1;
    }
    while i < 48 && pipe_w[i] != ' ' fuel 48 {
        put(pipe_w[i]);
        i = i + 1;
    }
    return 0;
}

fn pipe_line() -> u64 {
    pipe_every = get_dec();
    skip_sp();
    let p = ip;
    let n = 0;
    while n < 4000 && p < in_len && p < IN_CAP && inb[p] != ' ' && inb[p] != '\n' fuel 4096 {
        pipe_log[n] = inb[p];
        p = p + 1;
        n = n + 1;
    }
    ip = p;
    pipe_plen = n;
    pipe_jobs = get_dec();
    if pipe_jobs == 0 {
        pipe_jobs = ly_count(LY_PIPE);   // half the CPUs (lib/layout.tl)
    }
    if pipe_every < 2 {
        pipe_every = 0;
    }
    imp_root_every = pipe_every;
    return 0;
}

// One ended verifier (blocking); counts a failure.
fn pipe_reap() -> u64 {
    let st = bufaddr(pipe_st);
    store64(st, 0);
    let r = syscall6(61, wsub(0, 1), st, 0, 0, 0, 0);
    let t = 0;
    while t < 1048576 && r == wsub(0, 4) fuel 1048576 {
        t = t + 1;
        r = syscall6(61, wsub(0, 1), st, 0, 0, 0, 0);
    }
    if slt(r, 0) == 1 {
        pipe_live = 0;
        return 0;
    }
    if (load64(st) & 65535) != 0 {
        pipe_bad = wadd(pipe_bad, 1);
    }
    pipe_live = wsub(pipe_live, 1);
    return 0;
}

// After a block in the Y loop: 1 in a new verifier (its log open, the
// file reopened at the executor's read position), 0 in the executor.
fn pipe_fork(num: u64) -> u64 {
    let t = 0;
    while t < 1048576 && pipe_live >= pipe_jobs fuel 1048576 {
        t = t + 1;
        pipe_reap();
    }
    flush();
    let pid = syscall6(57, 0, 0, 0, 0, 0, 0);
    if slt(pid, 0) == 1 {
        ys_exit(43);
    }
    if pid != 0 {
        pipe_live = wadd(pipe_live, 1);
        pipe_n = wadd(pipe_n, 1);
        return 0;
    }
    pipe_child = 1;
    pipe_every = 0;
    imp_root_every = 0;
    let p = pipe_plen;
    if p > 4000 {
        ys_exit(43);
        return 0;
    }
    pipe_log[p] = '.';
    let k = p + 1;
    let d = 1;
    let j = 0;
    while j < 19 && d <= num / 10 fuel 20 {
        j = j + 1;
        d = d * 10;
    }
    while k < 4095 && d > 0 fuel 4096 {
        pipe_log[k] = '0' + (num / d) % 10;
        k = k + 1;
        d = d / 10;
    }
    pipe_log[k] = 0;
    let fd = syscall6(2, bufaddr(pipe_log), 577, 420, 0, 0, 0);
    if slt(fd, 0) == 1 {
        ys_exit(43);
    }
    syscall6(33, fd, 1, 0, 0, 0, 0);
    syscall6(33, fd, 2, 0, 0, 0, 0);
    let yf = syscall6(2, bufaddr(yf_path), 0, 0, 0, 0, 0);
    if slt(yf, 0) == 1 || syscall6(8, yf, wadd(yf_base, yf_e), 0, 0, 0, 0) != wadd(yf_base, yf_e) {
        ys_exit(43);
    }
    yf_fd = yf;
    n_blocks = 0;
    n_hash_ok = 0;
    n_linked = 0;
    n_hdr_ok = 0;
    n_body_ok = 0;
    n_exec = 0;
    n_exec_tx = 0;
    n_gas_ok = 0;
    n_rcpt_ok = 0;
    n_bloom_ok = 0;
    n_state_ok = 0;
    n_all_ok_off = n_all_ok;
    n_reorg = 0;
    n_gap = 0;
    n_txs = 0;
    n_state_def = 0;
    n_gas = 0;
    sum_us = 0;
    sum_lag = 0;
    n_timed = 0;
    n_bnd_ok = 0;
    return 1;
}

// The verifier at its last block, or the executor after the file.
fn pipe_end() -> u64 {
    if pipe_child == 1 {
        summary();
        flush();
        if all_ok_n() != n_blocks {
            exit(45);
        }
        exit(0);
    }
    let t = 0;
    while t < 1048576 && pipe_live > 0 fuel 1048576 {
        t = t + 1;
        pipe_reap();
    }
    pipe_word(0);
    put(' ');
    pipe_word(1);
    put('=');
    put_num(pipe_n);
    put(' ');
    pipe_word(2);
    put('=');
    put_num(pipe_bad);
    put(' ');
    pipe_word(3);
    put('=');
    put_num(wsub(fol_now_us(), pipe_t0) / 1000);
    put('\n');
    flush();
    if pipe_bad > 0 {
        exit(44);
    }
    return 0;
}

// ---- Y: blocks from an RLP chain file ----
const YF_CAP = 134217728 - TL_WASM * (134217728 - 16777216);   // file bytes buffered at a time (a block fits: RAW_CAP; 16 MiB in wasm)
const YF_LPOP = 134217728;  // bytes of each TL_PARX write log populated at the start
var yf_buf: [u8; YF_CAP];
var yf_path: [u8; 4096];    // NUL-terminated path
var yf_fd: u64;
var yf_s: u64;              // yf_buf[yf_s..yf_e) holds unread file bytes
var yf_e: u64;
var yf_eof: u64;
var yf_tail: u64;           // Y tail: idle microseconds before the end (0: none)
var yf_ts: [u8; 16];        // nanosleep

// Tail mode: 1 while the file may still grow (it grew within tail of idle0,
// the time it was first found not to have grown), after a 1 ms sleep; 0 at
// its end.
fn yf_wait(idle0: u64) -> u64 {
    if yf_tail == 0 || wsub(fol_now_us(), idle0) > yf_tail {
        return 0;
    }
    let ts = bufaddr(yf_ts);
    store64(ts, 0);
    store64(ts + 8, 1000000);
    syscall6(35, ts, 0, 0, 0, 0, 0);
    return 1;
}
var yf_base: u64;           // the file offset of yf_buf[0]

// Until yf_buf holds n unread bytes (moving them to its start first when
// they would not fit); 0 if the file ends before.
// The unread bytes to yf_buf's start.
fn yf_compact() -> u64 {
    let s = yf_s;
    let e = yf_e;
    if s > e {
        ys_exit(99);
        return 0;
    }
    mem_copy(bufaddr(yf_buf), wadd(bufaddr(yf_buf), s), e - s);
    yf_base = wadd(yf_base, s);
    yf_e = e - s;
    yf_s = 0;
    return 0;
}

fn yf_need(n: u64) -> u64 {
    if wadd(yf_s, n) > YF_CAP {
        yf_compact();
    }
    let idle0 = 0;
    let st = 0;
    while st < 1099511627776 && wsub(yf_e, yf_s) < n fuel 1099511627776 {
        st = st + 1;
        if yf_eof == 1 {
            return 0;
        }
        let e = yf_e;
        if e > YF_CAP {
            ys_exit(99);
            return 0;
        }
        let yb = bufaddr(yf_buf);
        let r = syscall6(0, yf_fd, yb + e, YF_CAP - e, 0, 0, 0);
        if r == 0 && yf_tail != 0 {
            if idle0 == 0 {
                idle0 = fol_now_us();
            }
            if yf_wait(idle0) == 0 {
                yf_eof = 1;
            }
        } else if r == 0 || slt(r, 0) == 1 {
            yf_eof = 1;
        } else {
            yf_e = wadd(e, r);
            idle0 = 0;
        }
    }
    if wsub(yf_e, yf_s) < n {
        return 0;
    }
    return 1;
}

// The RLP item at a (lim bytes there): its payload's length, with
// yf_ih set to its header's; 2^64 - 1 when it does not fit in lim.
var yf_ih: u64;
@span(a, lim) fn yf_item(a: u64, lim: u64) -> u64 {
    yf_ih = 1;
    if lim == 0 {
        return 18446744073709551615;
    }
    let b = mem_ld8(a, lim, 0);
    let len = 0;
    if b < 0x80 {
        yf_ih = 0;
        len = 1;
    } else if b < 0xb8 {
        len = b - 0x80;
    } else if b < 0xc0 {
        let ll = b - 0xb7;
        if ll + 1 > lim {
            return 18446744073709551615;
        }
        let k = 0;
        while k < ll fuel 8 {
            let x = 1 + k;
            if x >= lim {
                return 18446744073709551615;     // never: ll + 1 <= lim
            }
            len = (len << 8) | mem_ld8(a, lim, x);
            k = k + 1;
        }
        yf_ih = 1 + ll;
    } else if b < 0xf8 {
        len = b - 0xc0;
    } else {
        let ll = b - 0xf7;
        if ll + 1 > lim {
            return 18446744073709551615;
        }
        let k = 0;
        while k < ll fuel 8 {
            let x = 1 + k;
            if x >= lim {
                return 18446744073709551615;     // never: ll + 1 <= lim
            }
            len = (len << 8) | mem_ld8(a, lim, x);
            k = k + 1;
        }
        yf_ih = 1 + ll;
    }
    if len > lim || yf_ih > lim - len {
        return 18446744073709551615;
    }
    return len;
}

// The transactions of the block of total bytes at a (its second field's
// items), counted without decoding them: 0 when it does not parse (the
// import then reports the block).
@span(a, total) fn yf_ntx(a: u64, total: u64) -> u64 {
    let bl = yf_item(a, total);
    if bl == 18446744073709551615 {
        return 0;
    }
    let o = yf_ih;
    let end = wadd(o, bl);
    let ha = mem_sl(a, total, o, bl);
    let hl = yf_item(ha, bl);
    if hl == 18446744073709551615 {
        return 0;
    }
    o = wadd(wadd(o, yf_ih), hl);
    if o > end {
        return 0;
    }
    let tn = end - o;
    let ta = mem_sl(a, total, o, tn);
    let tl = yf_item(ta, tn);
    if tl == 18446744073709551615 {
        return 0;
    }
    o = wadd(o, yf_ih);
    let te = wadd(o, tl);
    let n = 0;
    let st = 0;
    while st < 16777216 && o < te fuel 16777216 {
        st = st + 1;
        prefetch(wadd(wadd(a, o), 1024));      // the walk 1 KB (a few txs) ahead: each length read waits on its line otherwise
        let inn = te - o;
        let ia = mem_sl(a, total, o, inn);
        let il = yf_item(ia, inn);
        if il == 18446744073709551615 {
            return n;
        }
        o = wadd(wadd(o, yf_ih), il);
        n = wadd(n, 1);
    }
    return n;
}

// TL_PARX (exec/par_ahead.tl): the next window's blocks, buffered whole,
// to the workers before the first of them imports: at most the blocks the
// Y line has left, and past its first block only while their transactions
// fit pax_txmax (so every one gets a header); from q bytes past the next
// block (TL_PX_EARLY: the window still running has them, par_ahead.tl pax_next).
fn yf_window(cnt: u64, done: u64, q: u64) -> u64 {
    let m = pax_max();
    if cnt != 0 && wsub(cnt, done) < m {
        m = wsub(cnt, done);
    }
    let sl = pax_g_off();
    if yf_s > YF_CAP / 2 {
        // the unread bytes to the buffer's start first, so the window is never cut short (or left empty) by the buffer's end
        yf_compact();
    }
    let p = q;
    let i = 0;
    let nt = 0;
    let tmax = 0;
    while i < m && i < 65536 && yf_need(wadd(p, 1)) == 1 fuel 65536 {
        let at = wadd(yf_s, p);
        if at >= YF_CAP {
            ys_exit(99);
            return 0;
        }
        let b = yf_buf[at];
        let total = 0;
        if b >= 0xf8 {
            let ll = b - 0xf7;
            if yf_need(wadd(wadd(p, 1), ll)) == 0 {
                break;
            }
            let at2 = wadd(yf_s, p);
            let len = 0;
            let k = 0;
            while k < ll fuel 8 {
                let x = wadd(wadd(at2, 1), k);
                if x >= YF_CAP {
                    ys_exit(99);
            return 0;
                }
                len = (len << 8) | yf_buf[x];
                k = k + 1;
            }
            if len > RAW_CAP {
                break;
            }
            total = 1 + ll + len;
        } else if b >= 0xc0 {
            total = 1 + b - 0xc0;
        } else {
            break;
        }
        if total > RAW_CAP || wadd(wadd(yf_s, p), total) > YF_CAP || yf_need(wadd(p, total)) == 0 {
            break;
        }
        let tot = total;
        let ba = mem_sl(bufaddr(yf_buf), YF_CAP, wadd(yf_s, p), tot);
        let bt = yf_ntx(ba, tot);
        if i == 0 {
            tmax = pax_txmax(bt);
        } else if wadd(nt, bt) > tmax {
            break;
        }
        nt = wadd(nt, bt);
        mem_st64(sl, 131072, 2 * i, wsub(p, q));
        mem_st64(sl, 131072, 2 * i + 1, total);
        p = wadd(p, total);
        i = i + 1;
    }
    pax_start(wadd(wadd(bufaddr(yf_buf), yf_s), q), i, nt);
    return 0;
}

// ---- Y senders: recovered across blocks in forked workers ----
// "Y <path> <offset> <count> <senders> [<ahead>]": senders > 0 forks that
// many workers (at most YS_MAXW) before the first block; worker w walks the
// same file region (mmap) and, for every block k with k mod senders == w,
// recovers its txs' senders as drivers/node_senders.tl does (recover_sender;
// per tx a status byte, 0 recovered, and the 20-byte sender) into a shared
// mapping: a ring of ahead slots (default YS_AHEAD blocks past the one being
// imported) and a hint region per worker. The import takes block k's hints
// from its slot as an N line's (import.tl imp_hint: a tx whose status is not
// 0, or a block a worker could not decode, is recovered here), so every
// verdict and count is the inline one. After the file:
//   ysenders workers=<n> blocks=<hinted blocks> txs=<hinted txs>
//            fallback=<blocks recovered here> wait_ms=<import waiting>
//            exec=<workers re-executed: "re-executed workers" below; 0
//            under TL_YSFORK=1, when they stay plain forks>
// Off (inline) under pipelined verification (O lines).
const YS_MAXW = 16;
const YS_AHEAD = 4096;
const YS_HREG = 67108864;   // hint bytes per worker
const YS_REC = 63;          // per tx: the 21-byte sender hint, then HD_HX
                            // bytes of hd_aa's recovery hints (handler.tl)
var ys_n: u64;              // workers (0: inline)
var ys_ahead: u64;
// The ring: a header page (word 0 the blocks imported, worker w's hint
// bytes consumed at word 8 + 8 w), then 32-byte slots (YS_SL bytes with
// both), then a YS_HREG hint region per worker; mapped once per process,
// YS_RING bytes (MAP_NORESERVE: pages are used as touched).
const YS_SL = 33558528;     // 4096 + 32 * 1048576 (the most ahead)
const YS_RING = 1107300352; // YS_SL + YS_MAXW * YS_HREG
const YS_RW = 138412544;    // YS_RING / 8
var ys_mem: u64;            // the ring (0 until the first Y line with workers)
var ys_len: u64;            // YS_RING once mapped (the workers are told it)
const YS_EBN = 8192;        // YS_MAXW * 512
const YS_SLW = 4194816;     // YS_SL / 8
var ys_eb: u64;             // the workers' exec blocks (YS_EBN bytes, shared)
// Each worker is a YsWorker token from its fork until it is killed and
// reaped, and waits in ys_pid (the session's park table) between the two:
// only ys_park and ys_unpark write a slot, only ys_end (SIGKILL, then the
// reap) or ys_reaped (ys_take's poll reaped it) ends a worker, and the code
// that runs while workers are parked (yf_import's block loop and the
// functions of this file it calls, such as do_block: "callees;") exits only
// through the drain ys_exit, which ends every slot first (#651: a first bad
// block exited past the workers' teardown). ys_stop empties the table on
// every return, so yf_import ends every worker before it returns and the
// follower's main does not run while any is parked (docs/TYPESTATE.md,
// Parking).
session YsWorker {
    -> YsLive by ys_fork;
    YsLive -> by ys_park;
    -> YsLive by ys_unpark;
    YsLive -> by ys_end;
    YsLive -> by ys_reaped;
    parks ys_pid;
    drain ys_exit;
    callers;
    callees;
    outlives;
}
var ys_pid: [u64; YS_MAXW];
var ys_ppid: u64;
var ys_ts: [u8; 16];        // nanosleep
var ys_st: [u8; 16];        // wait4 status
var ys_tmp: [u8; 64];       // one sender
var ys_blocks: u64;
var ys_fall: u64;
var ys_wait: u64;
var ys_w: [u8; 64] = "ysenders workers blocks txs fallback wait_ms exec ";
var ys_execd: u64;          // workers started re-executed (the last Y line)

fn ys_word(k: u64) -> u64 {
    let i = 0;
    while i < 64 && k > 0 fuel 64 {
        if ys_w[i] == ' ' {
            k = k - 1;
        }
        i = i + 1;
    }
    while i < 64 && ys_w[i] != ' ' fuel 64 {
        put(ys_w[i]);
        i = i + 1;
    }
    return 0;
}

// The ring, as a span: ys_mem is 0 or a YS_RING-byte mapping (ys_fdmap or
// nd_shm of YS_RING, its only assignments).
@span(return, YS_RING) fn ys_ring() -> u64 {
    if ys_mem == 0 {
        ys_exit(72);
        exit(72);
    }
    return ys_mem;
}

// The exec blocks, as a span: ys_eb is 0 or nd_shm(YS_EBN).
@span(return, YS_EBN) fn ys_ebp() -> u64 {
    if ys_eb == 0 {
        ys_exit(72);
        exit(72);
    }
    return ys_eb;
}

// The ring's memfd: a new one, and n bytes of one mapped read-write and
// shared (0 when that fails).
@trusted("memfd_create(2) of the NUL-terminated 8-byte global ys_mname: no other memory argument") fn ys_memfd() -> u64 { return syscall6(319, bufaddr(ys_mname), 0, 0, 0, 0, 0); }
@trusted("mmap(2) with no hint of n read-write MAP_SHARED and MAP_NORESERVE bytes of fd, a memfd of at least n bytes: a result at or above 2^47 is the kernel's -errno and returns 0, any other maps n bytes") @span(return, n) fn ys_fdmap(fd: u64, n: u64) -> u64 {
    let m = syscall6(9, 0, n, 3, 16385, fd, 0);
    if m >= 140737488355328 { return 0; }
    return m;
}

// The ring in a new memfd (its fd into ys_mfd, sized YS_RING) into ys_mem;
// ys_mem stays 0 when any step fails (the memfd closed again).
fn ys_ring_new() -> u64 {
    let f = ys_memfd();
    if slt(f, 0) == 1 {
        return 0;
    }
    if syscall6(77, f, YS_RING, 0, 0, 0, 0) != 0 {
        syscall6(3, f, 0, 0, 0, 0, 0);
        return 0;
    }
    ys_mem = ys_fdmap(f, YS_RING);
    if ys_mem == 0 {
        syscall6(3, f, 0, 0, 0, 0, 0);
        return 0;
    }
    ys_mfd = f;
    return 0;
}

// MADV_DONTFORK (10) or MADV_DOFORK (11) of the n bytes at a.
@trusted("madvise(2) MADV_DONTFORK (10) or MADV_DOFORK (11), its only advice values (halts otherwise), of whole private anonymous mappings ys_dontfork read from /proc/self/maps (start and length as listed): the pages stay mapped in this process, only a fork leaves them out") fn ys_madv(a: u64, n: u64, adv: u64) -> u64 {
    if adv != 10 && adv != 11 { exit(81); }
    return syscall6(28, a, n, adv, 0, 0, 0);
}

// Re-executes the follower in a child just forked (exit 127 when that fails).
@trusted("execve(2) of the exec block ys_execblk wrote at s (s + 64 the NUL-terminated path, s the argv array, s + 16 the envp array, their strings inside its 512 bytes), in a child just forked, then exit_group(2) 127 when execve returns") fn ys_exec(s: u64) -> ! {
    syscall6(59, s + 64, s, s + 16, 0, 0, 0);
    return syscall6(231, 127, 0, 0, 0, 0, 0);
}

// A short wait: yields first, then sleeps 50 us a time.
fn ys_pause(k: u64) -> u64 {
    if k < 64 {
        syscall6(24, 0, 0, 0, 0, 0, 0);
        return 0;
    }
    let ts = bufaddr(ys_ts);
    store64(ts, 0);
    store64(ts + 8, 50000);
    syscall6(35, ts, 0, 0, 0, 0, 0);
    return 0;
}

// The byte length of the block RLP at p with avail bytes after it (header
// and payload), 0 when it is not a list or does not fit.
@span(p, avail) fn ys_blen(p: u64, avail: u64) -> u64 {
    if avail < 1 {
        return 0;
    }
    let b = mem_ld8(p, avail, 0);
    let total = 0;
    if b >= 0xf8 {
        let ll = b - 0xf7;
        if avail < 1 + ll {
            return 0;
        }
        let len = 0;
        let k = 0;
        while k < ll fuel 8 {
            let x = 1 + k;
            if x >= avail {
                return 0;                        // never: 1 + ll <= avail
            }
            len = (len << 8) | mem_ld8(p, avail, x);
            k = k + 1;
        }
        if len > RAW_CAP {
            return 0;
        }
        total = 1 + ll + len;
    } else if b >= 0xc0 {
        total = 1 + b - 0xc0;
    } else {
        return 0;
    }
    if total > RAW_CAP || total > avail {
        return 0;
    }
    return total;
}

// Worker w: from byte off of yf_path, cnt blocks (0: to the end); exits
// without flushing anything.
fn ys_child(w: u64, off: u64, cnt: u64) -> u64 {
    imp_pdeath(ys_ppid);                     // PR_SET_PDEATHSIG SIGKILL; gone with the importer
    if_txquiet = 1;
    let ring = ys_ring();
    let nw = ys_n;
    let ah = ys_ahead;
    if w >= YS_MAXW || nw == 0 || ah == 0 || ah > 1048576 {
        syscall6(231, 1, 0, 0, 0, 0, 0);
        return 0;
    }
    let fd = ys_ffd;
    if fd == 0 {
        fd = syscall6(2, bufaddr(yf_path), 0, 0, 0, 0, 0);
    }
    if slt(fd, 0) == 1 {
        syscall6(231, 0, 0, 0, 0, 0, 0);
    }
    let size = syscall6(8, fd, 0, 2, 0, 0, 0);
    if slt(size, 0) == 1 || (size <= off && yf_tail == 0) {
        syscall6(231, 0, 0, 0, 0, 0, 0);
    }
    // PROT_READ, MAP_PRIVATE; in tail mode 1 TiB, so the bytes appended
    // later are in the mapping too (a page is read at its first fault, and
    // only up to the size last seen)
    let ml0 = size;
    if yf_tail != 0 {
        ml0 = 1099511627776;
    }
    let mlen = ml0;
    let m = syscall6(9, 0, mlen, 1, 2, fd, 0);
    if m >= 140737488355328 {
        syscall6(231, 0, 0, 0, 0, 0, 0);
        return 0;
    }
    let reg = YS_SL + w * YS_HREG;           // its hint region, in the ring
    let cw = 8 + 8 * w;                      // its consumed word
    let p = off;
    let i = 0;
    let wp = 0;
    let idle0 = 0;
    let st = 0;
    while st < 1099511627776 && (cnt == 0 || i < cnt) fuel 1099511627776 {
        st = st + 1;
        let total = 0;
        if p < size {
            let av = size - p;
            let bp = mem_sl(m, mlen, p, av);
            total = ys_blen(bp, av);
        }
        if total == 0 {
            let ns = syscall6(8, fd, 0, 2, 0, 0, 0);
            if yf_tail != 0 && slt(ns, 0) == 0 && ns > size {
                size = ns;
                idle0 = 0;
                continue;
            }
            if idle0 == 0 {
                idle0 = fol_now_us();
            }
            if yf_wait(idle0) == 0 || syscall6(110, 0, 0, 0, 0, 0, 0) != ys_ppid {
                break;
            }
            continue;
        }
        idle0 = 0;
        if i % nw == w {
            let q = 0;
            let s2 = 0;
            while s2 < 1099511627776 && i >= wadd(mem_ld64(ring, YS_RW, 0), ah) fuel 1099511627776 {
                s2 = s2 + 1;
                ys_pause(q);
                q = wadd(q, 1);
                if q % 4096 == 0 && syscall6(110, 0, 0, 0, 0, 0, 0) != ys_ppid {
                    syscall6(231, 0, 0, 0, 0, 0, 0);
                }
            }
            let sw = 512 + (i % ah) * 4;     // its slot's first word
            let rp = bufaddr(fl_raw);
            mem_copy(rp, wadd(m, p), total);
            pn = 1;
            codec_err = 0;
            let e = 1;
            if total <= RAW_CAP {
                e = dec_field(DEC_DEP, FieldKind.Struct, S_BLOCK, 0, rp, total);
            }
            let nt = 0;
            let bad = 1;
            if e == 0 && rd_end == wadd(rp, total) {
                nt = pool_l(fld(0, B_TXS));
                bad = 0;
            }
            if nt > IMP_MAX_TX || nt * YS_REC > YS_HREG {
                nt = 0;
                bad = 1;
            }
            let len = nt * YS_REC;
            let at = wp;
            if nt > 0 {
                let empty = 0;
                if mem_ld64(ring, YS_RW, cw) == wp {
                    empty = 1;
                }
                if (at % YS_HREG) + len > YS_HREG {
                    at = wadd(at, YS_HREG - at % YS_HREG);
                }
                q = 0;
                let s3 = 0;
                while s3 < 1099511627776 && empty == 0 && wsub(wadd(at, len), mem_ld64(ring, YS_RW, cw)) > YS_HREG fuel 1099511627776 {
                    s3 = s3 + 1;
                    ys_pause(q);
                    q = wadd(q, 1);
                    if mem_ld64(ring, YS_RW, cw) == wp {
                        empty = 1;
                    }
                    if q % 4096 == 0 && syscall6(110, 0, 0, 0, 0, 0, 0) != ys_ppid {
                        syscall6(231, 0, 0, 0, 0, 0, 0);
                    }
                }
                let txs = fld(0, B_TXS);
                let t0 = pool_v(txs);
                let hr = mem_sl(ring, YS_RING, reg + at % YS_HREG, len);
                let tmp20 = bufaddr(ys_tmp);
                let k = 0;
                while k < nt fuel IMP_MAX_TX {
                    let h = mem_sl(hr, len, k * 21, 21);
                    let x = mem_sl(hr, len, nt * 21 + k * HD_HX, HD_HX);
                    hd_hx_none(x);
                    if recover_sender(wadd(t0, k), tmp20) == IfRes.Ok {
                        hd_hx_fill(wadd(t0, k), tmp20, x, 1);
                        store8(h, 0);
                        mem_copy(h + 1, tmp20, 20);
                    } else {
                        let z = 0;
                        while z < 21 fuel 21 {
                            store8(h + z, 0);
                            z = z + 1;
                        }
                        store8(h, 1);
                    }
                    k = k + 1;
                }
                wp = wadd(at, len);
            }
            mem_st64(ring, YS_RW, sw + 1, at);
            mem_st64(ring, YS_RW, sw + 2, nt);
            mem_st64(ring, YS_RW, sw + 3, bad);
            mem_st64(ring, YS_RW, sw, wadd(i, 1));
        }
        p = wadd(p, total);
        i = wadd(i, 1);
    }
    syscall6(231, 0, 0, 0, 0, 0, 0);
    return 0;
}

// ---- re-executed workers ----
// The workers are forked and at once re-execute the follower
// (/proc/self/exe) with TL_YSW=<ring memfd> <file fd> <worker> <workers>
// <ahead> <offset> <count> <tail us> <parent pid> <ring bytes> in their
// environment (main: ys_worker), so a worker shares no page with the
// importer: a fork that kept a large state's mappings would make every
// page the importer writes later a copy-on-write fault (and a copy while
// the worker lives). Around the forks, the parent's large anonymous
// writable mappings are MADV_DONTFORK, so the fork copies no page table
// of them either and leaves them writable in the parent.
var ys_mfd: u64;
var ys_ffd: u64;            // a re-executed worker's file
var ys_mname: [u8; 8] = "ysring";
var ys_exe: [u8; 16] = "/proc/self/exe";
var ys_envp: [u8; 4096] = "/proc/self/environ";   // paths in PATH_MAX buffers (open(2))
var ys_mapsp: [u8; 4096] = "/proc/self/maps";
var ys_envb: [u8; 65536];   // a re-executed worker's environment
var ys_maps: [u8; 4194304]; // /proc/self/maps (ys_dontfork)
var ys_key: [u8; 8] = "TL_YSW=";
var ys_kfork: [u8; 16] = "TL_YSFORK=";
var ys_arg: [u64; 10];
var ys_dfa: [u64; 64];      // the ranges made MADV_DONTFORK
var ys_dfl: [u64; 64];
var ys_dfn: u64;

// v in decimal at p; the byte after it.
@total @span(p, 20) fn ys_putd(p: u64, v: u64) -> u64 {
    let n = 1;
    let t = v;
    while n < 20 && t >= 10 fuel 20 {           // a u64 has at most 20 digits
        t = t / 10;
        n = n + 1;
    }
    let i = n;
    while i > 0 fuel 20 {
        i = i - 1;
        store8(p + i, '0' + v % 10);
        v = v / 10;
    }
    return p + n;
}

// Worker w's exec block at s: argv at s, envp at s + 16, the path at
// s + 64, its one environment string at s + 128.
@span(s, 512) fn ys_execblk(s: u64, ffd: u64, w: u64, off: u64, cnt: u64) -> u64 {
    let i = 0;
    while i < 16 fuel 16 {
        store8(s + 64 + i, ys_exe[i]);
        i = i + 1;
    }
    i = 0;
    while i < 7 fuel 8 {
        store8(s + 128 + i, ys_key[i]);
        i = i + 1;
    }
    ys_arg[0] = ys_mfd;
    ys_arg[1] = ffd;
    ys_arg[2] = w;
    ys_arg[3] = ys_n;
    ys_arg[4] = ys_ahead;
    ys_arg[5] = off;
    ys_arg[6] = cnt;
    ys_arg[7] = yf_tail;
    ys_arg[8] = ys_ppid;
    ys_arg[9] = ys_len;
    // ten numbers of at most 20 digits and their separators: they end by
    // byte 345
    let o = 135;
    i = 0;
    while i < 10 fuel 10 {
        if o > 480 {
            break;
        }
        if i > 0 {
            store8(s + o, ' ');
            o = o + 1;
        }
        let q = mem_sl(s, 512, o, 20);
        o = wadd(o, wsub(ys_putd(q, ys_arg[i]), q));
        i = i + 1;
    }
    if o < 512 {
        store8(s + o, 0);
    }
    store64(s, s + 64);
    store64(s + 8, 0);
    store64(s + 16, s + 128);
    store64(s + 24, 0);
    return 0;
}

// The environment (at most 64 KiB) into b; its length.
@span(b, 65536) fn ys_environ(b: u64) -> u64 {
    let n = 0;
    let fd = syscall6(2, bufaddr(ys_envp), 0, 0, 0, 0, 0);
    if slt(fd, 0) == 0 {
        let t = 0;
        while t < 1024 && n < 65536 fuel 1024 {
            t = t + 1;
            let r = syscall6(0, fd, b + n, 65536 - n, 0, 0, 0);
            if slt(r, 1) == 1 || r > 65536 - n {
                break;
            }
            n = n + r;
        }
        syscall6(3, fd, 0, 0, 0, 0, 0);
    }
    return n;
}

// A hex number at ys_maps[i..n) into ys_arg[0]; the index after it.
fn ys_hex(i: u64, n: u64) -> u64 {
    let v = 0;
    let d = 0;
    while d < 20 && i < n && i < 4194304 fuel 20 {
        d = d + 1;
        let c = ys_maps[i];
        if c >= '0' && c <= '9' {
            v = wadd(wmul(v, 16), c - '0');
        } else if c >= 'a' && c <= 'f' {
            v = wadd(wmul(v, 16), c - 87);
        } else {
            break;
        }
        i = i + 1;
    }
    ys_arg[0] = v;
    return i;
}

// on 1: every anonymous writable mapping of at least 1 MiB (not the one
// holding keep) MADV_DONTFORK, remembered; on 0: those back to MADV_DOFORK.
fn ys_dontfork(keep: u64, on: u64) -> u64 {
    if on == 0 {
        let k = 0;
        while k < ys_dfn && k < 64 fuel 64 {
            ys_madv(ys_dfa[k], ys_dfl[k], 11);
            k = k + 1;
        }
        ys_dfn = 0;
        return 0;
    }
    ys_dfn = 0;
    let cap = 4194304;
    let b = bufaddr(ys_maps);
    let n = 0;
    let fd = syscall6(2, bufaddr(ys_mapsp), 0, 0, 0, 0, 0);
    if slt(fd, 0) == 1 {
        return 0;
    }
    let t = 0;
    while t < 65536 && n < cap fuel 65536 {
        t = t + 1;
        let r = syscall6(0, fd, b + n, cap - n, 0, 0, 0);
        if slt(r, 1) == 1 || r > cap - n {
            break;
        }
        n = n + r;
    }
    syscall6(3, fd, 0, 0, 0, 0, 0);
    if n > cap {
        n = cap;
    }
    // "start-end perms offset dev inode [path]" per line
    let i = 0;
    let st = 0;
    while st < 1048576 && i < n fuel 1048576 {
        st = st + 1;
        i = ys_hex(i, n);
        let a = ys_arg[0];
        i = ys_hex(wadd(i, 1), n);
        let e = ys_arg[0];
        let wr = 0;
        let i2 = wadd(i, 2);
        if i2 < n && ys_maps[i2] == 'w' {
            wr = 1;
        }
        // the sixth field: a path, or none
        let f = 0;
        let anon = 1;
        let sp = 1;
        let q = 0;
        while q < 8192 && i < n && ys_maps[i] != '\n' fuel 8192 {
            q = q + 1;
            let c = ys_maps[i];
            if c == ' ' {
                sp = 1;
            } else {
                if sp == 1 {
                    f = wadd(f, 1);
                }
                sp = 0;
                if f == 4 && c != '0' {
                    anon = 0;
                }
                if f >= 5 {
                    anon = 0;
                }
            }
            i = i + 1;
        }
        i = wadd(i, 1);
        if wr == 1 && anon == 1 && e > a && e - a >= 1048576 && (keep < a || keep >= e) && ys_dfn < 64 {
            if ys_madv(a, e - a, 10) == 0 {
                let d = ys_dfn;
                if d < 64 {
                    ys_dfa[d] = a;
                    ys_dfl[d] = e - a;
                    ys_dfn = d + 1;
                }
            }
        }
    }
    return 0;
}

// A re-executed worker (TL_YSW in its environment): maps the ring, runs
// ys_child and exits; 0 in any other process.
fn ys_worker() -> u64 {
    let n = ys_environ(bufaddr(ys_envb));
    if n > 65536 {
        n = 65536;
    }
    // find TL_YSW= at the start of an entry
    let i = 0;
    let at = n;
    let st = 0;
    while st < 1048576 && wadd(i, 7) <= n && at == n fuel 1048576 {
        st = st + 1;
        let j = 0;
        while j < 7 fuel 8 {
            let x = wadd(i, j);
            if x >= n || ys_envb[x] != ys_key[j] {
                break;
            }
            j = j + 1;
        }
        if j == 7 {
            at = wadd(i, 7);
        } else {
            while i < n && ys_envb[i] != 0 fuel 65536 {
                i = i + 1;
            }
            i = wadd(i, 1);
        }
    }
    if at == n {
        return 0;
    }
    let k = 0;
    let p = at;
    while k < 10 fuel 10 {
        let x = 0;
        let d = 0;
        while d < 20 && p < n fuel 20 {
            d = d + 1;
            let c = ys_envb[p];
            if c < '0' || c > '9' {
                break;
            }
            x = wadd(wmul(x, 10), c - '0');
            p = p + 1;
        }
        ys_arg[k] = x;
        p = wadd(p, 1);
        k = k + 1;
    }
    ys_ffd = ys_arg[1];
    ys_n = ys_arg[3];
    ys_ahead = ys_arg[4];
    yf_tail = ys_arg[7];
    ys_ppid = ys_arg[8];
    ys_len = ys_arg[9];
    if ys_len != YS_RING || ys_n == 0 || ys_ahead == 0 || ys_ffd == 0 {
        syscall6(231, 1, 0, 0, 0, 0, 0);
    }
    ys_mem = ys_fdmap(ys_arg[0], YS_RING);
    if ys_mem == 0 {
        syscall6(231, 1, 0, 0, 0, 0, 0);
    }
    ys_child(ys_arg[2], ys_arg[5], ys_arg[6]);
    return 0;
}

// Forks the workers over the Y region; ys_n stays 0 when none start.
// The ring's one try per process (ys_rtry 1 once made): a memfd mapping
// (ys_ring_new), else shared anonymous memory; 0 when neither maps, and
// later Y lines then run without workers rather than map again.
var ys_rtry: u64;
fn ys_ring_map() -> u64 {
    if ys_rtry == 1 {
        return ys_mem;
    }
    ys_rtry = 1;
    ys_ring_new();
    if ys_mem == 0 {
        ys_mem = nd_shm(YS_RING);
    }
    return ys_mem;
}

fn ys_start(want: u64, ahead: u64, off: u64, cnt: u64) -> u64 {
    ys_n = 0;
    if want == 0 || pipe_every != 0 || pipe_child == 1 {
        return 0;
    }
    if want > YS_MAXW {
        want = YS_MAXW;
    }
    if ahead == 0 {
        ahead = YS_AHEAD;
    }
    if ahead > 1048576 {
        ahead = 1048576;
    }
    // the ring, mapped once per process: a memfd the re-executed workers map
    // too (MAP_SHARED | MAP_NORESERVE), or with no memfd MAP_SHARED |
    // MAP_ANONYMOUS | MAP_NORESERVE. ys_stop truncates the memfd (its pages
    // freed) and a later Y line sizes it again, zero; an anonymous ring's
    // header and slots are zeroed instead. TL_YSFORK=1, or no memfd: forked
    // workers that keep the parent's mappings
    let plain = 0;
    if imp_env(bufaddr(ys_kfork), 10, 0) == 1 {
        plain = 1;
    }
    if ys_mem == 0 {
        if ys_ring_map() == 0 {
            return 0;
        }
    } else if ys_mfd != 0 {
        if syscall6(77, ys_mfd, YS_RING, 0, 0, 0, 0) != 0 {
            return 0;
        }
    } else {
        ys_zero();
    }
    ys_len = YS_RING;
    ys_ahead = ahead;
    ys_n = want;
    ys_ppid = syscall6(39, 0, 0, 0, 0, 0, 0);
    flush();
    let w = 0;
    let eb = 0;
    let ffd = 0;
    ys_execd = 0;
    if ys_mfd != 0 && plain == 0 {
        ffd = syscall6(2, bufaddr(yf_path), 0, 0, 0, 0, 0);
        if ys_eb == 0 {
            // MAP_SHARED | MAP_ANONYMOUS: one 512-byte exec block per worker
            ys_eb = nd_shm(YS_EBN);
        }
        if slt(ffd, 0) == 0 && ys_eb != 0 {
            eb = 1;
        }
    }
    if eb != 0 {
        ys_dontfork(ys_eb, 1);
    }
    while w < want fuel YS_MAXW {
        let s = 0;
        if eb != 0 {
            let sb = mem_sl(ys_ebp(), YS_EBN, w * 512, 512);
            ys_execblk(sb, ffd, w, off, cnt);
            ys_execd = w + 1;
            s = sb;
        }
        let c = ys_fork(s, w, off, cnt);
        if c == 0 {
            break;
        }
        ys_park(w, c);
        w = w + 1;
    }
    if eb != 0 {
        ys_dontfork(ys_eb, 0);
    }
    if slt(ffd, 1) == 0 {
        syscall6(3, ffd, 0, 0, 0, 0, 0);
    }
    if w < want {
        // fewer than asked: the ones forked take blocks no one else would
        ys_n = want;
        ys_stop();
        return 0;
    }
    return 0;
}

// The ring's header page and slots zeroed (an anonymous ring used again).
fn ys_zero() -> u64 {
    let r = ys_ring();
    let k = 0;
    while k < YS_SLW fuel YS_SLW {
        mem_st64(r, YS_RW, k, 0);
        k = k + 1;
    }
    return 0;
}

// Forks worker w (s: its exec block, or 0 for none): the worker's pid, 0
// when the fork failed. The child re-executes at once, or runs ys_child,
// and never returns.
fn ys_fork(s: u64, w: u64, off: u64, cnt: u64) -> YsLive {
    let pid = syscall6(57, 0, 0, 0, 0, 0, 0);
    if pid == 0 {
        if s != 0 {
            // re-exec at once: no page of the parent's state is ever
            // shared (its large mappings are not even in this child)
            ys_exec(s);
        }
        ys_child(w, off, cnt);
    }
    if slt(pid, 0) == 1 { return 0; }
    return pid;
}
@total fn ys_park(w: u64, c: YsLive) -> u64 { ys_pid[w % YS_MAXW] = c; return 0; }
@total fn ys_unpark(w: u64) -> YsLive { let c = ys_pid[w % YS_MAXW]; ys_pid[w % YS_MAXW] = 0; return c; }
// Kills worker c and reaps it.
fn ys_end(c: YsLive) -> u64 {
    syscall6(62, c, 9, 0, 0, 0, 0);
    let t = 0;
    while t < 1048576 && syscall6(61, c, bufaddr(ys_st), 0, 0, 0, 0) == wsub(0, 4) fuel 1048576 {
        t = t + 1;
    }
    return 0;
}
// Worker c exited and was reaped (ys_take's wait4).
@total fn ys_reaped(c: YsLive) -> u64 { return 0; }

// Block k's hints into imp_hint (imp_hint_n), from its worker; inline (no
// hints) when the workers are off or the block's worker is gone.
fn ys_take(k: u64) -> u64 {
    if ys_n == 0 {
        return 0;
    }
    let ring = ys_ring();
    let nw = ys_n;
    let ah = ys_ahead;
    if nw > YS_MAXW || ah == 0 || ah > 1048576 {
        ys_exit(99);
        return 0;
    }
    let sw = 512 + (k % ah) * 4;             // its slot's first word
    let w = k % nw;
    let k1 = wadd(k, 1);
    if mem_ld64(ring, YS_RW, sw) != k1 {
        let t0 = fol_now_us();
        let q = 0;
        while q < 1099511627776 && mem_ld64(ring, YS_RW, sw) != k1 fuel 1099511627776 {
            ys_pause(q);
            q = q + 1;
            if q % 1024 == 0 && mem_ld64(ring, YS_RW, sw) != k1 {
                let st = bufaddr(ys_st);
                store64(st, 0);
                if syscall6(61, ys_pid[w], st, 1, 0, 0, 0) == ys_pid[w] {
                    let c = ys_unpark(w);
                    if c != 0 { ys_reaped(c); }
                    if mem_ld64(ring, YS_RW, sw) != k1 {
                        ys_wait = wadd(ys_wait, wsub(fol_now_us(), t0));
                        ys_stop();
                        ys_fall = wadd(ys_fall, 1);
                        return 0;
                    }
                }
            }
        }
        ys_wait = wadd(ys_wait, wsub(fol_now_us(), t0));
    }
    let at = mem_ld64(ring, YS_RW, sw + 1);
    let nt = mem_ld64(ring, YS_RW, sw + 2);
    if mem_ld64(ring, YS_RW, sw + 3) != 0 {
        ys_fall = wadd(ys_fall, 1);
    }
    if nt > IMP_MAX_TX {
        nt = 0;                              // never: a worker keeps nt <= IMP_MAX_TX
    }
    if nt > 0 {
        let hr = mem_sl(ring, YS_RING, YS_SL + w * YS_HREG + at % YS_HREG, nt * YS_REC);
        mem_copy(imp_hint, hr, nt * 21);
        mem_copy(imp_hx, wadd(hr, nt * 21), nt * HD_HX);
        imp_hint_n = nt;
        imp_hx_n = nt;
        ys_blocks = wadd(ys_blocks, 1);
        mem_st64(ring, YS_RW, 8 + 8 * w, wadd(at, nt * YS_REC));
    }
    mem_st64(ring, YS_RW, 0, k1);
    return 0;
}

// Stops and reaps the workers, frees the ring's pages.
fn ys_stop() -> u64 {
    let w = 0;
    while w < YS_MAXW fuel YS_MAXW {
        let c = ys_unpark(w);
        if c != 0 { ys_end(c); }
        w = w + 1;
    }
    if ys_n != 0 {
        if ys_mfd != 0 {
            syscall6(77, ys_mfd, 0, 0, 0, 0, 0);    // the ring's pages freed (ys_start sizes it again)
        }
        ys_n = 0;
    }
    return 0;
}

// The drain: an exit while workers may be running (do_block's first bad
// block, a pipelined verifier's fork failing) ends every worker first.
fn ys_exit(code: u64) -> ! {
    let w = 0;
    while w < YS_MAXW fuel YS_MAXW {
        let c = ys_unpark(w);
        if c != 0 { ys_end(c); }
        w = w + 1;
    }
    return px_exit(code);           // and the parallel workers (PxWorker)
}

// " <word k>=<v>" on the ysenders line.
fn ys_kv(k: u64, v: u64) -> u64 { put(' '); ys_word(k); put('='); return put_num(v); }
fn ys_report(n: u64, h0: u64) -> u64 {
    ys_word(0);
    ys_kv(1, n);
    ys_kv(2, ys_blocks);
    ys_kv(3, wsub(imp_hinted, h0));
    ys_kv(4, ys_fall);
    ys_kv(5, ys_wait / 1000);
    ys_kv(6, ys_execd);
    put('\n');
    flush();
    return 0;
}

// The Y line: opens the path after the tag and imports each block in turn
// (do_block, no B line: the number and hash come from the header). 0 at the
// end of the file; 1 when it cannot be opened, ends inside a block or holds
// something other than a list.
fn yf_import() -> u64 {
    skip_sp();
    let p = ip;
    let n = 0;
    while n < 4000 && p < in_len && p < IN_CAP && inb[p] != ' ' && inb[p] != '\n' && inb[p] != '\r' fuel 4096 {
        yf_path[n] = inb[p];
        p = p + 1;
        n = n + 1;
    }
    ip = p;
    yf_path[n] = 0;
    // optional: the byte offset of the first block to import (a snapshot
    // line's yoff=) and how many blocks to import (0: to the end)
    let off = get_dec();
    let cnt = get_dec();
    // optional: sender recovery workers and how far ahead they may run
    let ysw = get_dec();
    let ysa = get_dec();
    // optional: tail seconds (the file may still be growing)
    yf_tail = wmul(get_dec(), 1000000);
    yf_fd = syscall6(2, bufaddr(yf_path), 0, 0, 0, 0, 0);
    if slt(yf_fd, 0) == 1 {
        return 1;
    }
    if off != 0 && syscall6(8, yf_fd, off, 0, 0, 0, 0) != off {
        return 1;
    }
    yf_base = off;
    yf_s = 0;
    yf_e = 0;
    yf_eof = 0;
    let done = 0;
    pipe_t0 = fol_now_us();
    // the first verifier: from the state so far to the first <every>-th block
    let pe = pipe_every;
    if pe != 0 && imp_have_parent == 1 && pipe_fork(imp_p_number) == 1 {
        cnt = wsub(pe, imp_p_number % pe);
    }
    pax_dwant = 0;
    if ta_on == 1 || (quiet == 1 && pe == 0 && pipe_child == 0) {
        pax_dwant = 1;
    }
    pax_dauto = 0;               // a D line set its own root processes
    pax_dline = 0;
    if ta_on == 0 {
        pax_dauto = 1;
    } else {
        pax_dline = ta_nw;
    }
    pax_init();
    nd_prefault(pax_lgm, YF_LPOP, 0);                  // the write logs' first pages present (MADV_POPULATE_WRITE):
    nd_prefault(wadd(pax_lgm, PAX_LOGCAP), YF_LPOP, 0); // no first-touch fault per page in the committer
    if ta_on == 1 {
        pax_dpin(ta_pid);
        pax_dpin(ta_rpid);
        imp_rc_pin(ta_rpid, ta_nw);
    }
    if pax_droots() == 1 && ta_on == 0 && quiet == 1 && pe == 0 && pipe_child == 0 {
        // TL_PARX in replay mode (Q line: verdicts only for bad blocks): the state
        // roots on another core (store/trie_async.tl) unless TL_PARX_D=0 or a D line started it
        prestate_reset();
        state_root(bufaddr(fl_tmp));
        flush();
        // TL_PARX_D=k (k >= 2): each root split between the k cores par_ahead.tl left
        if pax_d >= 2 {
            ta_nw = pax_d;
        }
        st_x_on();               // long-lived forks: new slot entries in the overlay
        if ta_start() == 0 {
            imp_root_every = 4611686018427387904;
            imp_rq_start();
            pax_dpin(ta_pid);
            pax_dpin(ta_rpid);
            imp_rc_pin(ta_rpid, ta_nw);
        }
    }
    ys_blocks = 0;
    ys_fall = 0;
    ys_wait = 0;
    let h0 = imp_hinted;
    ys_start(ysw, ysa, off, cnt);
    let ysn = ys_n;
    let bad = 0;
    let st = 0;
    while st < 1099511627776 && (cnt == 0 || done < cnt) && yf_need(1) == 1 fuel 1099511627776 {
        st = st + 1;
        let q = pax_next(pe | pipe_child);
        if q != 0 {
            let crd = cr_ev(CR_DISP, 0);
            yf_window(cnt, wadd(done, pax_left()), q - 1);
            cr_back(crd);
        }
        let at = yf_s;
        if at >= YF_CAP {
            bad = 1;                 // never: yf_need(1) left a byte
            break;
        }
        let b = yf_buf[at];
        let total = 0;
        if b >= 0xf8 {
            let ll = b - 0xf7;
            if yf_need(1 + ll) == 0 {
                bad = 1;
                break;
            }
            let at2 = yf_s;
            let len = 0;
            let k = 0;
            let lbad = 0;
            while k < ll fuel 8 {
                let x = wadd(wadd(at2, 1), k);
                if x >= YF_CAP {
                    lbad = 1;        // never: yf_need(1 + ll) left them
                    break;
                }
                len = (len << 8) | yf_buf[x];
                k = k + 1;
            }
            if len > RAW_CAP || lbad == 1 {
                bad = 1;
                break;
            }
            total = 1 + ll + len;
        } else if b >= 0xc0 {
            total = 1 + b - 0xc0;
        } else {
            bad = 1;
            break;
        }
        if total > RAW_CAP || yf_need(total) == 0 {
            bad = 1;
            break;
        }
        let s1 = yf_s;
        mem_copy(bufaddr(fl_raw), wadd(bufaddr(yf_buf), s1), total);
        yf_s = wadd(s1, total);
        sn_yoff = wadd(wadd(yf_base, yf_s), 1);
        prestate_reset();
        have_b = 0;
        let okb = n_all_ok;
        ys_take(done);
        pax_before();
        do_block(0, total);
        cr_mark(CR_BDONE, imp_p_number);
        imp_hint_n = 0;
        flush();
        done = wadd(done, 1);
        if pe != 0 && pipe_child == 0 && n_all_ok == wadd(okb, 1) && imp_root_deferred == 0 && imp_p_number % pe == 0 && pipe_fork(imp_p_number) == 1 {
            cnt = wadd(done, pe);
        }
    }
    ys_stop();
    if ysn > 0 {
        ys_report(ysn, h0);
    }
    if bad == 1 {
        return 1;
    }
    pax_after();
    pax_stop();
    syscall6(3, yf_fd, 0, 0, 0, 0, 0);
    sn_yoff = 0;
    if pipe_child == 1 || pipe_every != 0 {
        pipe_end();
    }
    if cnt != 0 && done < cnt {
        return 1;
    }
    return 0;
}

fn do_block(num: u64, rawlen: u64) -> u64 {
    // replay mode times one block in TIME_EVERY (two clock syscalls each)
    let timed = quiet == 0 || n_blocks % TIME_EVERY == 0;
    if n_blocks == 0 {
        cr_mark(CR_YSTART, 0);
    }
    let t0 = 0;
    if timed {
        t0 = fol_now_us();
    }
    let sealed = 0;
    rep_unlink = 0;
    rep_drop_n = 0;
    pn = 1;
    codec_err = 0;
    cap_full = 0;
    imp_st_mark(ST_IO);
    if rawlen > RAW_CAP {
        ys_exit(99);                     // never: R and N lines and Y blocks fit RAW_CAP
        return 0;
    }
    let rp = bufaddr(fl_raw);
    let e = dec_field(DEC_DEP, FieldKind.Struct, S_BLOCK, 0, rp, rawlen);
    imp_st_mark(ST_DEC);
    if have_b == 0 {
        // An R line alone: the number is the header's (the previous block's
        // + 1 when it does not decode) and the hash the sealed header's, so
        // hash_ok checks nothing; parent links still chain every block.
        num = wadd(imp_p_number, 1);
        if e == 0 && rd_end == wadd(rp, rawlen) {
            num = imp_u(fld(0, 0), I_NUMBER);
            imp_seal(0);
            sealed = 1;
            mem_copy(bufaddr(fl_bh), bufaddr(imp_hash), 32);
        }
    }
    have_b = 0;
    if n_blocks == 0 {
        t_first = t0;
        b_first = num;
    }
    n_blocks = wadd(n_blocks, 1);
    b_last = num;
    if e != 0 || rd_end != wadd(rp, rawlen) {
        if pend_n > 0 {
            pend_release(pend_n, 0, num, 8);
        }
        line_head(num);
        put(' ');
        w(22);
        if cap_full != 0 {
            put(' ');
            put_code(ImpErr.UnavCap);
        }
        put('\n');
        imp_have_parent = 0;
        snap_bad = 1;
        t_last = fol_now_us();
        return 0;
    }
    let hdr = fld(0, 0);
    let inner = imp_inner(hdr);
    let ntx = pool_l(fld(0, B_TXS));
    n_txs = wadd(n_txs, ntx);
    if sealed == 0 {
        imp_seal(0);
    }
    let hash_ok = mem_eq(bufaddr(imp_hash), bufaddr(fl_bh), 32);
    n_hash_ok = wadd(n_hash_ok, hash_ok);
    if imp_u(hdr, I_NUMBER) == 0 {
        // Block 0: checked against the chainspec genesis (G line) and the
        // root of its alloc (A/S lines after B 0), as drivers/node_import.tl.
        if pend_n > 0 {
            pend_release(pend_n, 0, num, 8);
        }
        line_head(num);
        kv(1, ntx);
        put(' ');
        w(55);
        put('=');
        e = imp_genesis(0);
        if e == 0 && hash_ok == 1 {
            w(15);
            n_genesis_ok = wadd(n_genesis_ok, imp_genesis_root_ok);
            let gk = fol_root_ok(e);
            if gk != 0 {
                fol_all_ok(gk);
            }
            imp_advance(0);
            fol_ring_save();
        } else {
            w(16);
            put(' ');
            w(12);
            put('=');
            put_code(e);
            g_bad = 1;
            snap_bad = 1;
        }
        put('\n');
        t_last = fol_now_us();
        return 0;
    }
    // The verdicts are worked out first and the blk line printed whole at
    // the end (debug output of the stages comes before it), so a held
    // block's line is in out[] in one piece.
    // Link: the last block, a recent one (reorg), or none (anchor / gap);
    // lk is its word, larg the reorg depth or the blocks missed.
    let par = pool_span(fld(inner, I_PARENT), 32);
    let linked = 0;
    let anchored = 0;
    let lk = 21;
    let larg = 0;
    if imp_have_parent == 0 {
        lk = 20;
        anchored = 1;
        rep_unlink = 1;
    } else if num == wadd(imp_p_number, 1) && mem_eq(par, imp_p_hash_m(), 32) == 1 {
        lk = 15;
        linked = 1;
    } else if num > 0 && num <= imp_p_number && fol_ring_has(num - 1, par) == 1 {
        lk = 18;
        larg = wsub(wadd(imp_p_number, 1), num);
        n_reorg = wadd(n_reorg, 1);
        pend_drop_from(num);
        fol_ring_drop_above(num - 1, imp_p_number);
        fol_ring_restore(num - 1);
        linked = 1;
    } else if num > wadd(imp_p_number, 1) {
        lk = 19;
        larg = wsub(wsub(num, imp_p_number), 1);
        n_gap = wadd(n_gap, 1);
        imp_have_parent = 0;
        anchored = 1;
        rep_unlink = 1;
    } else {
        imp_have_parent = 0;
        rep_unlink = 1;
    }
    e = imp_header_alone(hdr);
    if e == 0 && linked == 1 {
        e = imp_header_parent(hdr);
    }
    let first = e;
    if e == 0 {
        n_hdr_ok = wadd(n_hdr_ok, 1);
        n_linked = wadd(n_linked, linked);
    }
    let hdr_v = b2v(e != 0);
    imp_st_mark(ST_HDR);
    e = imp_body(0);
    imp_st_mark(ST_BODY);
    if first == 0 {
        first = e;
    }
    if e == 0 {
        n_body_ok = wadd(n_body_ok, 1);
    }
    let body_v = b2v(e != 0);
    let txr_v = 2 - 2 * imp_tx_root_checked;
    if first == 0 {
        fpx_hand(rp, rawlen);       // node/fpx.tl: the persistent TL_PAR workers take it
    }
    e = imp_execute(0);
    let r = imp_exec_reached;
    let send_v = 2;
    if r >= 1 {
        send_v = 0;
    }
    let exec_v = 2;
    if r >= 2 {
        exec_v = 0;
        n_exec = wadd(n_exec, 1);
        n_gas = wadd(n_gas, imp_u(hdr, I_GAS_USED));
        if ntx > 0 {
            n_exec_tx = wadd(n_exec_tx, 1);
        }
    }
    let v = 2;
    if r >= 2 {
        v = 1;
        if imp_gas_sum == imp_u(hdr, I_GAS_USED) {
            v = 0;
            n_gas_ok = wadd(n_gas_ok, 1);
        }
    }
    let gas_v = v;
    v = 2;
    // receipts staged for the verifier (imp_rq_on): their root and bloom
    // count once it checked them (ta_finish), as the state root does
    let rq = imp_rq_on;
    if e == ImpErr.ReceiptsRoot {
        v = 1;
    } else if e == 0 || e == ImpErr.Bloom || e == ImpErr.StateRoot || e == ImpErr.UnavStateRoot {
        v = 0;
        if rq == 0 {
            n_rcpt_ok = wadd(n_rcpt_ok, 1);
        }
    }
    let rcpt_v = v;
    // Bloom: accumulated over every executed tx, compared here so it is
    // known even when an earlier check failed.
    v = 2;
    if r >= 2 && rq == 1 {
        v = 0;
    } else if r >= 2 {
        v = 1;
        if mem_eq(imp_bloom_m(), pool_span(fld(inner, I_BLOOM), 256), 256) == 1 {
            v = 0;
            n_bloom_ok = wadd(n_bloom_ok, 1);
        }
    }
    let bloom_v = v;
    v = 2;
    if e == 0 && imp_root_deferred == 1 {
        n_state_def = wadd(n_state_def, 1);
    } else if e == 0 {
        v = 0;
        n_state_ok = wadd(n_state_ok, 1);
        let bel = epoch_len;
        if bel == 0 {
            bel = 21600;
        }
        if wadd(num, 1) % bel == 0 {
            n_bnd_ok = wadd(n_bnd_ok, 1);
        }
    } else if e == ImpErr.StateRoot {
        v = 1;
    }
    let state_v = v;
    let fs0 = nfin_seen;
    let fe0 = nfin_r_epoch;
    let fv0 = nfin_r_view;
    v = fin_check(num);
    // held: no verified certificate yet, in fin mode (a descendant's may
    // finalize it); its verdict is the placeholder "pend" until released
    let held = 0;
    if fin_mode == 1 && v == 2 && hash_ok == 1 {
        held = 1;
    }
    if v == 0 {
        n_fin_ok = wadd(n_fin_ok, 1);
    } else if v == 1 {
        n_fin_bad = wadd(n_fin_bad, 1);
    } else if held == 0 {
        n_fin_na = wadd(n_fin_na, 1);
    }
    let fin_v = v;
    // all ok: every check that ran passed; a state root compared with
    // the header's that did not match (state=bad) is not ok, one deferred
    // to a later covering check or unavailable (state=na) still counts
    let rk = fol_root_ok(e);
    if gas_v == 0 && rcpt_v == 0 && bloom_v == 0 && first == 0 && hash_ok == 1 && linked + anchored > 0 {
        if rk != 0 {
            fol_all_ok(rk);
        }
    }
    if first == 0 {
        first = e;
    }
    // Same commit / abort rule as drivers/node_import.tl.
    let committed = 0;
    if e == 0 || e == ImpErr.UnavStateRoot {
        state_commit();
        committed = 1;
        if ta_on == 1 {
            ta_rq_root = pool_span(fld(inner, I_RECEIPTS_ROOT), 32);
            ta_rq_bloom = pool_span(fld(inner, I_BLOOM), 256);
            ta_stale = 1;
            ta_ship(num, pool_span(fld(inner, I_STATE_ROOT), 32));
        }
    } else if e <= 100 || e >= 107 {
        state_abort();
    }
    imp_advance(0);
    fol_ring_save();
    imp_st_mark(ST_COMMIT);
    let t1 = 0;
    let lag = 0;
    if timed {
        t1 = fol_now_us();
        t_last = t1;
        sum_us = wadd(sum_us, wsub(t1, t0));
        let bms = imp_ms(hdr);
        let tms = t1 / 1000;
        if tms > bms {
            lag = tms - bms;
        }
        sum_lag = wadd(sum_lag, lag);
        n_timed = wadd(n_timed, 1);
    }
    if n_out + 4096 > OUT_CAP {
        // room for the whole line
        flush();
    }
    let all_ok = gas_v == 0 && rcpt_v == 0 && bloom_v == 0 && first == 0 && hash_ok == 1 && linked + anchored > 0 && fin_v != 1;
    // Replay mode prints no line for a block that is all ok and not held,
    // so none is built.
    let lmark = n_out;
    let vpos = 0;
    let ln = 0;
    if held == 1 || quiet == 0 || all_ok == 0 {
        line_head(num);
        kv(1, ntx);
        put(' ');
        w(2);
        put('=');
        w(lk);
        if lk == 18 || lk == 19 {
            put(':');
            put_num(larg);
        }
        verdict(3, hdr_v);
        verdict(4, body_v);
        verdict(5, txr_v);
        verdict(6, send_v);
        verdict(7, exec_v);
        verdict(8, gas_v);
        // staged receipts: na here, like a deferred root (the verifier's)
        verdict(9, rcpt_v + 2 * rq * b2v(rcpt_v == 0));
        verdict(10, bloom_v + 2 * rq * b2v(bloom_v == 0));
        verdict(11, state_v);
        if held == 1 {
            put(' ');
            w(43);
            put('=');
            vpos = wsub(n_out, lmark);
            w2(0);
        } else {
            verdict(43, fin_v);
        }
        put(' ');
        w(12);
        put('=');
        put_code(first);
        kv(13, wsub(t1, t0));
        kv(14, lag);
        put('\n');
        let lnn = wsub(n_out, lmark);
        let ld = mem_sl(bufaddr(linebuf), OUT_CAP, 0, lnn);
        let lsrc = mem_sl(bufaddr(out), OUT_CAP, lmark, lnn);
        pend_copy(ld, lsrc, lnn);
        ln = lnn;
        n_out = lmark;
    }
    // The line (out[lmark..n_out]) waits in linebuf while the held run is
    // dealt with, so the lines of older blocks come first: the run given up
    // when this block broke its chain, the blocks a reorg replaced dropped,
    // or the run finalized by this block's certificate. Then this block's
    // line, or the block held until it is proven.
    if rep_unlink == 1 && pend_n > 0 {
        pend_release(pend_n, 0, num, 8);
    }
    if rep_drop_n > 0 {
        proof_line(rep_drop_first, rep_drop_last, rep_drop_n, num, 118);
    }
    if fin_v == 0 && pend_n > 0 {
        pend_release(pend_n, 1, num, 0);
    } else if fin_v == 1 && pend_n > 0 {
        proof_line(pend_num[0], pend_num[pend_n - 1], pend_n, num, 7);
    }
    let pend_before = pend_n;
    if held == 1 {
        let show = 1;
        if quiet == 1 && all_ok {
            show = 0;
        }
        pend_add(num, ln, vpos, show);
    } else if quiet == 0 || all_ok == 0 {
        let i = 0;
        while i < ln && i < OUT_CAP fuel OUT_CAP {
            put(linebuf[i]);
            i = i + 1;
        }
    }
    if all_ok == 0 && snap_on == 1 && snap_bad == 0 && stop_bad == 1 && committed == 0 && linked == 1 && snap_last != wsub(num, 1) && pend_before == 0 && imp_root_every <= 1 {
        // The block changed no committed state: snapshot its parent (from
        // the ring, the fin round as before its certificate), where a
        // replay resumes once the block imports after a fix.
        fol_ring_restore(wsub(num, 1));
        nfin_seen = fs0;
        nfin_r_epoch = fe0;
        nfin_r_view = fv0;
        snap_write(epoch_len);
        snap_last = wsub(num, 1);
    }
    if all_ok == 0 {
        snap_bad = 1;
    }
    if stop_bad == 1 && all_ok == 0 {
        if pend_n > 0 {
            pend_release(pend_n, 0, num, 11);
        }
        // do_block can stop inside Y, before its ordinary worker teardown.
        // Reap those workers before closing the async verifier's input: a
        // fork may hold a copy of its pipe. Keep this block's verdict and
        // exit 7 (through the drain), rather than EOF's root accounting or
        // exit 44.
        ys_stop();
        pax_stop();
        ta_finish();
        summary();
        ys_exit(7);
    }
    if all_ok && snap_on == 1 && snap_bad == 0 && snap_every != 0 && wsub(num, snap_base) % snap_every == 0 && root_settle(num) == 1 {
        if pend_n == 0 {
            snap_write(epoch_len);
            snap_last = num;
        } else {
            snap_due = 1;
        }
    } else if snap_due == 1 && all_ok && pend_n == 0 && snap_on == 1 && snap_bad == 0 && root_settle(num) == 1 {
        snap_write(epoch_len);
        snap_last = num;
        snap_due = 0;
    }
    if epoch_len != 0 && wadd(num, 1) % epoch_len == 0 && hash_ok == 1 && fin_v != 1 {
        // the next epoch's identity: from a finalized boundary block, or a
        // held one that keeps the current identity; a held one with a new
        // identity waits for its proof (pend_release)
        let ex = fld(inner, I_EXTRA);
        let exl = pool_l(ex);
        let exa = pool_span(ex, exl);
        if fin_v == 0 || fin_mode == 0 || (held == 1 && bnd_trusted(num, exa, exl) == 1) {
            fin_learn(num, exa, exl);
        } else if held == 1 && exl <= 65536 {
            bnd_have = 1;
            bnd_num = num;
            bnd_len = exl;
            pend_copy(bufaddr(bnd_x), exa, exl);
            w(49);
            put(' ');
            put_num(num);
            put(' ');
            w2(12);
            put('\n');
        }
    }
    let se = sum_every;
    if se > 0 && n_blocks % se == 0 {
        summary();
    }
    return 0;
}

// ---- X lines: chunks forked over the loaded state ----

var par_w: [u8; 64] = "par jobs failed wall_ms exit ";
fn par_word(k: u64) -> u64 {
    let i = 0;
    while i < 64 && k > 0 fuel 64 {
        if par_w[i] == ' ' {
            k = k - 1;
        }
        i = i + 1;
    }
    while i < 64 && par_w[i] != ' ' fuel 64 {
        put(par_w[i]);
        i = i + 1;
    }
    return 0;
}

fn par_fork() -> u64 {
    if par_n == PAR_MAX {
        exit(43);
    }
    skip_sp();
    let p = ip;
    let n = 0;
    while n < 4000 && p < in_len && p < IN_CAP && inb[p] != ' ' && inb[p] != '\n' fuel 4096 {
        par_log[n] = inb[p];
        p = p + 1;
        n = n + 1;
    }
    ip = p;
    par_log[n] = 0;
    let dl = snap_get_path(1);
    let delta = 1;
    if dl == 1 && load8(sn_lp()) == '-' {
        delta = 0;
    }
    if par_n == 0 {
        par_t0 = fol_now_us();
    }
    // a genesis state still waiting for its tries (state_full.tl's sf_gen)
    // gets them here, once, instead of in every chunk
    prestate_reset();
    flush();
    let pid = syscall6(57, 0, 0, 0, 0, 0, 0);
    if slt(pid, 0) == 1 {
        exit(43);
    }
    if pid != 0 {
        if par_n == PAR_MAX {
            exit(43);
        }
        par_pid[par_n] = pid;
        par_n = par_n + 1;
        skip_line();
        return 0;
    }
    // the child: O_WRONLY | O_CREAT | O_TRUNC
    let fd = syscall6(2, bufaddr(par_log), 577, 420, 0, 0, 0);
    if slt(fd, 0) == 1 {
        exit(43);
    }
    syscall6(33, fd, 1, 0, 0, 0, 0);
    syscall6(33, fd, 2, 0, 0, 0, 0);
    if delta == 1 {
        if snap_load_delta() != 0 {
            exit(9);
        }
        if sn_epoch_len != 0 {
            epoch_len = sn_epoch_len;
            if_epoch_len = epoch_len;
        }
        snap_last = imp_p_number;
        fol_ring_save();
    }
    if yf_import() != 0 {
        exit(42);
    }
    if pend_n > 0 {
        pend_release(pend_n, 0, b_last, 10);
    }
    let ta_fail = root_eof();
    summary();
    flush();
    if ta_fail == 1 {
        exit(44);
    }
    exit(0);
    return 0;
}

// EOF with chunks forked: wait for each; "par jobs=<n> failed=<m>
// wall_ms=<first fork to last exit>", a "par exit=<status> <k>" line per
// failed chunk; exit 44 when any failed.
var par_st: [u8; 16];       // wait4 status
fn par_wait() -> u64 {
    let st = bufaddr(par_st);
    let bad = 0;
    let k = 0;
    while k < par_n fuel PAR_MAX {
        store64(st, 0);
        let t = 0;
        while t < 1048576 && syscall6(61, par_pid[k], st, 0, 0, 0, 0) == wsub(0, 4) fuel 1048576 {
            t = t + 1;
        }
        let s = load64(st) & 65535;
        if s != 0 {
            bad = wadd(bad, 1);
            par_word(0);
            put(' ');
            par_word(4);
            put('=');
            if (s & 127) == 0 {
                put_num((s >> 8) & 255);
            } else {
                put_num(128 + (s & 127));
            }
            put(' ');
            put_num(k);
            put('\n');
        }
        k = k + 1;
    }
    par_word(0);
    put(' ');
    par_word(1);
    put('=');
    put_num(par_n);
    put(' ');
    par_word(2);
    put('=');
    put_num(bad);
    put(' ');
    par_word(3);
    put('=');
    put_num(wsub(fol_now_us(), par_t0) / 1000);
    put('\n');
    flush();
    if bad > 0 {
        exit(44);
    }
    return 0;
}

fn main() -> u64 {
    hash_use_jit();                  // crypto/hash_jit.tl: generated keccak and sha256
    tempo_schemas();
    sum_every = SUMMARY_EVERY;
    snap_last = 18446744073709551615;
    nfin_init();
    nfin_chain = 4217;
    epoch_len = 21600;
    if_epoch_len = epoch_len;
    fol_init();
    ys_worker();
    let chain = 4217;
    let inited = 0;
    let num = 0;
    let nt = 0;
    let lines = 0;
    while lines < 1000000000 fuel 1000000000 {
        lines = lines + 1;
        // the head's read workers (node/rpc_workers.tl), then the RPC
        // served until the next input line
        if rh_lfd != 0 && rh_line_ready() == 0 {
            rwp_fresh();
        }
        rh_wait();
        if fol_line() == 0 {
            break;
        }
        let tag = get_tag();
        if tag != 'J' {
            rjm_tick = wadd(rjm_tick, 1);    // node/rpc_memo.tl: every input but J moves the head tag
        }
        if tag == 'V' {
            // V <fork ordinal> <activation timestamp | n>: the chain spec
            if imp_v_line() != 0 {
                px_exit(41);
            }
        } else if tag == 'C' {
            chain = get_dec();
            nfin_chain = chain;
        } else if tag == 'B' {
            if inited == 0 {
                imp_init(imp_sched_spec(chain));
                inited = 1;
            }
            num = get_dec();
            get_hex(bufaddr(fl_bh), 64);
            get_dec();
            nt = 0;
            have_fin = 0;
            have_b = 1;
            prestate_reset();
            if num == 0 {
                imp_genesis_reset();
            }
        } else if tag == 'T' {
            if nt >= MAX_TX {
                px_exit(6);
            }
            get_hex(bufaddr(fl_tx), 32);
            nt = nt + 1;
        } else if tag == 'A' {
            get_hex(bufaddr(pa), 64);
            get_hex(bufaddr(pb), 64);
            let pnonce = get_dec();
            let cl = get_hex(bufaddr(pc), 1048576);
            let ca = mem_sl(bufaddr(pc), 1048576, 0, cl);
            prestate_account(bufaddr(pa), bufaddr(pb), pnonce, ca, cl);
            if num == 0 {
                imp_genesis_account(bufaddr(pa), bufaddr(pb), pnonce, bufaddr(pc), cl);
            }
        } else if tag == 'S' {
            get_hex(bufaddr(pa), 64);
            get_hex(bufaddr(pb), 64);
            get_hex(bufaddr(pc), 1048576);
            prestate_slot(bufaddr(pa), bufaddr(pb), bufaddr(pc));
            if num == 0 {
                imp_genesis_slot(bufaddr(pa), bufaddr(pb), bufaddr(pc));
            }
        } else if tag == 'W' {
            let wl = get_hex(bufaddr(pc), 1048576);
            witness_node(bufaddr(pc), wl);
        } else if tag == 'M' {
            // M <rlp trie node hex>: a node of the head block's post-state
            // from upstream's eth_getProof (node/state_store.tl
            // witness_more), for a proof whose path the witness left
            let ml = get_hex(bufaddr(pc), 1048576);
            witness_more(bufaddr(pc), ml);
        } else if tag == 'F' {
            get_hex(bufaddr(fl_tmp), 64);
        } else if tag == 'G' {
            // G <nonce> <timestamp> <gas limit> <base fee> <extra> <mix> <coinbase>
            if inited == 0 {
                imp_init(imp_sched_spec(chain));
                inited = 1;
            }
            get_hex(bufaddr(pa), 64);
            let gts = get_dec();
            let ggl = get_dec();
            let gbf = get_dec();
            let gxl = get_hex(bufaddr(g_extra), 65536);
            get_hex(bufaddr(pb), 64);
            get_hex(bufaddr(fl_tmp), 64);
            imp_genesis_header(bufaddr(pa), gts, ggl, gbf, bufaddr(g_extra), gxl, bufaddr(pb), bufaddr(fl_tmp));
        } else if tag == 'O' {
            pipe_line();
        } else if tag == 'D' {
            // D [canary]: state roots on a second core (store/trie_async.tl):
            // a verifier forked here from the state so far checks every
            // later block's root while this process executes the next ones
            // with its roots deferred; at EOF "async_root checked=<n>
            // bad=<m> first_bad=<block>" before the summary, which then
            // counts the checked blocks as state_ok; exit 44 on a bad root.
            // The verifier checks the receipts root and bloom too (node/
            // import.tl imp_rq, unless TL_DRCPT=0), counted as rcpt_ok and
            // bloom_ok the same way; canary 3 and 4 flip a bit of the 5th
            // block's receipts root and bloom.
            ta_canary = get_dec();
            // D <canary> <workers> [<members>]: the verifier splits each
            // root between that many processes (store/trie_async.tl pv_),
            // with the storage tries whose root has that many members (16)
            ta_nw = get_dec();
            ta_minc = get_dec();
            imp_rc_dl = ta_nw;   // TL_RC's default: these root processes get cores of their own
            // seal a genesis load and sync the tries, so both copies
            // start from clean tries
            prestate_reset();
            state_root(bufaddr(fl_tmp));
            flush();
            st_x_on();           // long-lived forks: new slot entries in the overlay
            if ta_start() == 0 {
                imp_root_every = 4611686018427387904;
                imp_rq_start();
            }
        } else if tag == 'Q' {
            // Q <summary every> <stop at the first bad block: 0|1> [<root
            // every>]: replay mode, a blk line only for a block that is not
            // all ok, no TXG lines.
            quiet = 1;
            if_txquiet = 1;
            if_nohist = 1 - rjm_on;      // with no RPC, no older blocks' proofs to file
            sum_every = get_dec();
            if sum_every == 0 {
                sum_every = SUMMARY_EVERY;
            }
            stop_bad = get_dec();
            // optional third number: check the state root only every that
            // many blocks (import.tl imp_root_every; 0 or 1: every block)
            imp_root_every = get_dec();
        } else if tag == 'L' {
            // L: live (after a replay): one blk line per block again,
            // a summary every SUMMARY_EVERY blocks.
            quiet = 0;
            if_nohist = 0;
            sum_every = SUMMARY_EVERY;
        } else if tag == 'R' || tag == 'N' {
            // N <hints> <raw block>: the block with its senders recovered by
            // drivers/node_senders.tl (scripts/node-replay/run.sh SENDERS=n);
            // 21 bytes per tx, used for this block only (import.tl imp_hint).
            if inited == 0 {
                imp_init(imp_sched_spec(chain));
                inited = 1;
            }
            if tag == 'N' {
                let hn = get_hex(bufaddr(fl_raw), RAW_CAP);
                imp_hint_n = IMP_MAX_TX + 1;
                if hn % 21 == 0 && hn <= IMP_MAX_TX * 21 {
                    mem_copy(imp_hint, bufaddr(fl_raw), hn);
                    imp_hint_n = hn / 21;
                }
            }
            let n = get_hex(bufaddr(fl_raw), RAW_CAP);
            if have_b == 0 {
                // no B line: what B does for the prestate and certificate
                prestate_reset();
            }
            do_block(num, n);
            imp_hint_n = 0;
            let ra = mem_sl(bufaddr(fl_raw), RAW_CAP, 0, n);
            if have_fin == 1 {
                let fl = fin_len;
                let ca = mem_sl(bufaddr(fin), 4096, 0, fl);
                rpc_after_block(ra, n, ca, fl);
            } else {
                rpc_after_block(ra, n, bufaddr(fin), 0);
            }
            flush();
        } else if tag == 'Y' {
            // Y <path>: every block of a file of concatenated block RLPs
            // (the file tempo import reads), each as an R line alone
            if inited == 0 {
                imp_init(imp_sched_spec(chain));
                inited = 1;
            }
            if yf_import() != 0 {
                px_exit(42);
            }
        } else if tag == 'P' {
            // P <every> <path> [keep]: write snapshots (node/snap.tl) to path
            // after every block number divisible by every (0: none) and at
            // EOF, while every block so far was all ok; keep 1: each to
            // <path>.<number> instead of replacing one file.
            snap_every = get_dec();
            snap_get_path(0);
            sn_keep = get_dec();
            snap_on = 1;
            if sn_keep == 2 {
                // deltas of what changes past the state loaded so far
                snap_base = imp_p_number;
                snap_track_begin();
            }
        } else if tag == 'U' {
            // U <path> [workers [split]]: resume from a snapshot instead of the
            // genesis (no G / block 0 lines); its state root must match its
            // header (snapshot_root=ok) or the run stops (exit 9). The next
            // R line is the snapshot block's child. workers > 1 builds the
            // storage tries in that many forked processes (store/state.tl
            // st_compact_par; an account with split slots or more, 65536 by
            // default, as 16 subtries); the state is the same. A memory
            // image (an I line's, node/snap.tl) loads instead of a snapshot
            // in a few hundred milliseconds (split 1: every region read
            // into memory instead of the slot slab and node pool mapped).
            if inited == 0 {
                imp_init(imp_sched_spec(chain));
                inited = 1;
            }
            snap_get_path(1);
            sn_par = get_dec();
            sn_split = get_dec();
            if snap_load() != 0 {
                px_exit(9);
            }
            if sn_epoch_len != 0 {
                epoch_len = sn_epoch_len;
                if_epoch_len = epoch_len;
            }
            snap_last = imp_p_number;
            fol_ring_save();
        } else if tag == 'I' {
            // I <path>: the state as a memory image (node/snap.tl) that a
            // later U line maps instead of loading (a build of the same
            // state layout); right after a U line, or between blocks.
            // Prints image_fail and goes on when it cannot be written.
            if inited == 0 {
                imp_init(imp_sched_spec(chain));
                inited = 1;
            }
            snap_get_path(1);
            snap_image_write(epoch_len);
        } else if tag == 'X' {
            // X <log> <delta|-> <file> [<offset> <count>]: a chunk in a
            // child forked from this process (sharing its loaded state,
            // copy on write) with stdout and stderr on <log>: the delta
            // (snap_load_delta, "-" none) over the state so far, then the
            // Y line's blocks, the EOF summary and exit. The parent goes
            // on with the next line and waits for every chunk at EOF.
            if inited == 0 {
                imp_init(imp_sched_spec(chain));
                inited = 1;
            }
            par_fork();
        } else if tag == 'Z' {
            fin_len = get_hex(bufaddr(fin), 4096);
            have_fin = 1;
            fin_mode = 1;
        } else if tag == 'K' {
            fin_mode = 1;
            let kn = get_hex(bufaddr(kx), 65536);
            let ka = mem_sl(bufaddr(kx), 65536, 0, kn);
            fin_learn(0, ka, kn);
        } else if tag == 'E' {
            epoch_len = get_dec();
            // a chain whose epoch length is given (scripts/mixnet's
            // devnets) gets tempo's CurrentCommittee boundary system call
            // (exec's na_committee, from if_epoch_len)
            imp_epoch_len = epoch_len;
            if_epoch_len = epoch_len;
        } else if tag == 'H' {
            // H <port> [<bytes> [<code bytes> [<workers> [<no cache>]]]]: keep every
            // block for the JSON-RPC (node/rpc.tl; in a ring of that many
            // bytes, default RS_CAP; the trace capture's code table in that
            // many, node/rpc_trace_state.tl) and listen on 127.0.0.1:port
            // (0: no listener, J lines only), answering with that many read
            // workers (node/rpc_workers.tl; 0 or none: one at a time here);
            // no cache 1: answer without node/rpc_cache.tl
            let port = get_dec();
            let ringb = get_dec();
            let codeb = get_dec();
            let nwk = get_dec();
            rjc_no = get_dec();
            rjm_on = 1;
            if_nohist = 0;
            if nwk <= 64 {
                rwp_n = nwk;
            }
            if ringb != 0 && rpc_on == 0 {
                rs_cap = ringb;
            }
            if codeb != 0 && trs_ready == 0 {
                tc_code_cap = codeb;
            }
            if rh_listen(port) != 0 {
                px_exit(42);
            }
        } else if tag == 'J' {
            // J <one-line JSON-RPC request or batch>: answered on stdout
            // as "rpc <response>" between the blk lines
            if_nohist = 0;
            rpc_line();
        } else if tag == '#' {
            skip_line();
        } else {
            px_exit(4);
        }
    }
    if par_n > 0 {
        return par_wait();
    }
    // blocks still held at EOF were never proven: given up, and the state
    // past the last proven block is not snapshotted
    let held_eof = pend_n;
    if pend_n > 0 {
        pend_release(pend_n, 0, b_last, 10);
    }
    let ta_fail = root_eof();
    if snap_on == 1 && snap_bad == 0 && imp_have_parent == 1 && snap_last != imp_p_number && held_eof == 0 {
        snap_write(epoch_len);
    }
    summary();
    if ta_fail == 1 {
        flush();
        px_exit(44);
    }
    if imp_hinted > 0 {
        // senders taken from N lines instead of recovered here
        w2(14);
        put(' ');
        w2(15);
        put('=');
        put_num(imp_hinted);
        put('\n');
        flush();
    }
    return 0;
}
@halts("a test or tool: bad input or a failed check stops it");
