// xe_nb.tl: the xe kernel (src-tl/xe/xe_kern.tl) inside the offline
// builder's block loop (X-M1, docs/engine/xe_m1.md). node/import.tl's plain
// build branch asks xe_run_tx(k) before exec_tx: at the first transaction
// of a run, xe takes the longest run of admitted transactions from k
// (xe_detect: the kernel's shape, decided from the transaction's fields and
// sender before anything is read or written), reads every value the run
// needs from the node state into the kernel's arenas (xe_gather), runs the
// kernel over the run until its first transaction that is not plain
// success (xe_kernel), and answers each transaction of the run from the
// kernel's outputs (xe_take: status, gas, the receipt tail). The run's
// writes go to the node state once, when the loop leaves the run
// (xe_flush): only for the transactions the loop took, so the loop's gas
// cut, deadline or skips stay the import's. Any other transaction gets
// XE_PASS and runs exec_tx, after xe_leave dropped exec's per-block cache
// (sx_reset) once xe wrote; xe's first run after a generic transaction
// first flushes exec's batched writes into the node state (tp_bat_flush).
// xe keeps no values across runs, so retries, rewinds and decoys need
// nothing from it.
//
// TL_XE=1 turns it on (read once), TL_XE=2 is the shadow mode
// (src-tl/xe/xe_shadow.tl), TL_XE_CANARY=1 adds 1 to one balance xe writes
// in every run and TL_XE_CANARY=2 leaves out the write-back's zeroing
// of evicted seen entries, so a chain comparison must fail.

@deterministic;

const XE_RUNMAX = 4096;          // transactions a run
const XE_RECB = 1081344;         // XE_RUNMAX * XR_SZ (the run's records), then XE_RUNMAX result cells
const XE_RESO = 1048576;         // XE_RUNMAX * XR_SZ: the result cells
const XE_TS = 320;               // per-transaction scratch
const XE_TSB = 1310720;          // XE_RUNMAX * XE_TS
const XE_GMAX = 16384;           // balance cells a run reads
const XE_GB = 524288;            // XE_GMAX * 32
const XE_KB = 256;               // messages a keccak256_many call
const XE_KAB = 6144;             // its srcs, lens and dsts: 3 * XE_KB words
const XE_RT = 584;               // a receipt tail: 8 + 3 + 256 + 3 + 2 * 157
const XE_RT2 = 774;              // transferWithMemo's: 8 + 3 + 256 + 3 + 157 + 190 + 157
const XE_SB = 512;
const XE_BLTB = 8192;            // XE_NTOK * XE_NTOK * 2 templates of 256 bytes

// A transaction's scratch (XE_TS bytes).
const XNB_SEEN = 0;     // seen[h]'s slot key (hd_ftk's record)
const XNB_STRIE = 32;   // its trie key
const XNB_RING = 64;    // ring[pos]'s slot key
const XNB_RTRIE = 96;   // its trie key (when ring[pos] was empty)
const XNB_OLD = 128;    // ring[pos]'s value when gathered (the hash it evicts)
const XNB_PRE = 160;    // u(1): with XNB_OLD the preimage of seen[old]'s key
const XNB_OSEEN = 192;  // seen[old]'s slot key
const XNB_FL = 224;     // 1: old is nonzero
const XNB_VB = 232;     // valid_before
field XNB_VB: Timestamp;
const XNB_POS = 240;    // ring position
field XNB_POS: Off;
const XNB_KIND = 248;   // the call's kind: XR_K_TRANSFER or XR_K_MEMO
const XNB_MEMO = 256;   // transferWithMemo's memo word (calldata 68..100)
const XNB_MDIG = 288;   // its keccak256 (its bloom bits)

// Scratch (XE_SB bytes).
const XB_V = 0;        // a value
const XB_K = 32;       // a constant slot key
const XB_ACC = 64;     // an account's balance and code hash (64)
const XB_CB = 128;     // the block's coinbase, pad32
const XB_VTK = 160;    // FeeManager validator_tokens[coinbase]
const XB_TOPIC = 192;  // the Transfer topic
const XB_V2 = 224;
const XB_Z = 256;      // 32 zero bytes
const XB_CK = 288;     // collected_fees[coinbase]'s inner key
const XB_MTOPIC = 320; // the TransferWithMemo topic

var xe_k1: [u8; 8] = "TL_XE=";
var xe_mode: u64;      // TL_XE: 0 off, 1 on, 2 shadow
var xe_x4: u64;        // TL_XE=4: TL_XE=3 (xe_mode 3) with the hot segment's receipts and receipts root off the leader (src-tl/xe/xe_x4.tl)
var xe_ready: u64;
var xe_m: u64;         // the kernel's arenas (XE_BYTES)
var xe_recs: u64;      // the run's records (XR, a private slab as admission's) and result cells
var xe_tsc: u64;       // the run's per-transaction scratch
var xe_g: u64;         // the run's balance cells: tok | idx << 8, then the value read (lo, hi)
var xe_ka: u64;        // keccak256_many's arrays
var xe_ws: u64;        // the kernel's write set (unused: xe writes from its arenas)
var xe_rt: u64;        // the receipt tail xe_take builds
var xe_rt2: u64;       // transferWithMemo's
var xe_sb: u64;
var xe_tbloom: u64;    // the topic's bloom indices
var xe_mbloom: u64;    // TransferWithMemo's
var xe_blt: u64;       // receipt bloom templates (XE_BLTB, xe_bltp)
var xe_bltv: [u64; 32];   // 1: template j is built

// The block (xe_block_begin).
var xe_blk: u64;       // 1: this block may run xe
var xe_bwhy: u64;      // else why not (xe_why's 1-5)
var xe_fk: Fork;       // the block's Tempo fork
var xe_t0: u64;
var xe_bn: Len;
var xe_now: u64;
var xe_bf: u64;
var xe_bgl: u64;
var xe_chain: u64;
var xe_hvt: u64;       // handle: validator_tokens[coinbase]

// The run.
var xe_run: u64;       // its serial (stamps in xe_idx)
var xe_act: u64;       // 1: the run's outputs are being taken
var xe_k0: u64;        // its first transaction
var xe_ne: u64;        // transactions the kernel executed
@capacity(XE_RUNMAX, drop) var xe_nt: u64;    // of them taken by the loop
var xe_in: u64;        // 1: exec's batch was flushed since its last transaction
var xe_wrote: u64;     // 1: xe wrote since then
var xe_ptr0: u64;      // the ring pointer gathered
var xe_hptr: u64;      // handle: ring_ptr
var xe_gn: u64;        // cells gathered
var xe_nm: u64;        // transactions gathered
var xe_gcap: u64;      // transactions the next run may take (1 .. XE_RUNMAX)

// Counters (xe_summary).
var xe_ntx: u64;
var xe_npass: u64;
var xe_nruns: u64;
var xe_nrerun: u64;
var xe_nmemo: u64;     // of xe_ntx, transferWithMemo
var xe_nev: u64;       // evicted seen entries the write-back zeroed
var xe_nwrap: u64;     // runs whose ring pointer wrapped to 0
// The kernel's ring and expiry column are per-run scratch, by absolute ring
// slot (3,000,000 of them: 96 MiB and 24 MiB once the pointer has gone
// round): the slots runs used since the last release, [xe_rla, xe_rle)
// going forward from xe_rla (mod XE_RN), are released (xe_rel) every
// XE_RELN slots and when the pointer jumps (a rebuilt block).
const XE_RELN = 2048;
var xe_rlon: u64;      // 1: [xe_rla, xe_rle) holds slots not released
var xe_rla: u64;
var xe_rle: u64;
var xe_nrel: u64;      // releases
var xe_ug: u64;        // us: gather, kernel, write-back
var xe_uk: u64;
var xe_uw: u64;
var xe_ig: u64;        // instructions (with the builder's counter)
var xe_ik: u64;
var xe_iw: u64;

@span(return, XE_BYTES) fn xe_mm() -> u64 {
    if xe_m == 0 {
        xe_m = nd_mmap(XE_BYTES);
        nd_pool_note(xe_m, XE_BYTES, ND_P_XE_M);
    }
    if xe_m == 0 { exit(99); }
    return xe_m;
}

@span(return, XE_RECB) fn xe_recm() -> u64 {
    if xe_recs == 0 {
        xe_recs = nd_mmap(XE_RECB);
    }
    if xe_recs == 0 { exit(99); }
    return xe_recs;
}

@span(return, XE_TSB) fn xe_tsm() -> u64 {
    if xe_tsc == 0 {
        xe_tsc = nd_mmap(XE_TSB);
    }
    if xe_tsc == 0 { exit(99); }
    return xe_tsc;
}

@span(return, XE_GB) fn xe_gm() -> u64 {
    if xe_g == 0 {
        xe_g = nd_mmap(XE_GB);
    }
    if xe_g == 0 { exit(99); }
    return xe_g;
}

@span(return, XE_KAB) fn xe_kam() -> u64 {
    if xe_ka == 0 {
        xe_ka = nd_alloc(XE_KAB);
    }
    if xe_ka == 0 { exit(99); }
    return xe_ka;
}

@span(return, XE_WSB) fn xe_wsm() -> u64 {
    if xe_ws == 0 {
        xe_ws = nd_alloc(XE_WSB);
    }
    if xe_ws == 0 { exit(99); }
    return xe_ws;
}

@span(return, XE_RT) fn xe_rtm() -> u64 {
    if xe_rt == 0 {
        xe_rt = nd_alloc(XE_RT);
    }
    if xe_rt == 0 { exit(99); }
    return xe_rt;
}

@span(return, XE_RT2) fn xe_rt2m() -> u64 {
    if xe_rt2 == 0 {
        xe_rt2 = nd_alloc(XE_RT2);
    }
    if xe_rt2 == 0 { exit(99); }
    return xe_rt2;
}

@span(return, XE_BLTB) fn xe_bltm() -> u64 {
    if xe_blt == 0 {
        xe_blt = nd_alloc(XE_BLTB);
    }
    if xe_blt == 0 { exit(99); }
    return xe_blt;
}

@span(return, XE_SB) fn xe_sbm() -> u64 {
    if xe_sb == 0 {
        xe_sb = nd_alloc(XE_SB);
    }
    if xe_sb == 0 { exit(99); }
    return xe_sb;
}

// Run transaction i's kernel record and scratch.
@span(return, XR_SZ) @pre(i < XE_RUNMAX) fn xe_rec(i: u64) -> u64 {
    return mem_sl(xe_recm(), XE_RECB, XR_SZ * i, XR_SZ);
}

// Run transaction i's result cell (the kernel's: status | gas << 8).
@span(return, XE_RES) @pre(i < XE_RUNMAX) fn xe_resc(i: u64) -> u64 {
    return mem_sl(xe_recm(), XE_RECB, XE_RESO + XE_RES * i, XE_RES);
}

@span(return, XE_TS) @pre(i < XE_RUNMAX) fn xe_ts(i: u64) -> u64 {
    return mem_sl(xe_tsm(), XE_TSB, XE_TS * i, XE_TS);
}

// The kernel's balance cell of account i in token t (lo, hi), its flags
// byte, its misc words and ring slot p.
@insns(830) @span(return, 16) @pre(t < XE_NTOK && i < XE_MAXA) fn xe_cell(t: u64, i: u64) -> u64 {
    return mem_sl(xe_mm(), XE_BYTES, XE_COLB * t + 16 * i, 16);
}

@insns(830) @span(return, 1) @pre(i < XE_MAXA) fn xe_flg(i: u64) -> u64 {
    return mem_sl(xe_mm(), XE_BYTES, XE_FLG + i, 1);
}

@span(return, 512) fn xe_misc() -> u64 {
    return mem_sl(xe_mm(), XE_BYTES, XE_MISC, 512);
}

@span(return, 32) @pre(p < XE_RN) fn xe_ring(p: u64) -> u64 {
    return mem_sl(xe_mm(), XE_BYTES, XE_RING + 32 * p, 32);
}

// The u64 in the big-endian bytes at a (n <= 8).
@span(a, n) @pre(n <= 8) fn xe_be(a: u64, n: u64) -> u64 {
    let v = 0;
    let i = 0;
    while i < n fuel 8 {
        v = (v << 8) | load8(a + i);
        i = i + 1;
    }
    return v;
}

// A u128 (lo, hi) as 32 big-endian bytes at out32.
@total @span(out32, 32) fn xe_put128(out32: u64, lo: u64, hi: u64) -> u64 {
    store64(out32, 0);
    store64(out32 + 8, 0);
    store64(out32 + 16, bswap(hi));
    store64(out32 + 24, bswap(lo));
    return 0;
}

@total @span(a, 32) fn xe_w32z(a: u64) -> u64 {
    if (load64(a) | load64(a + 8) | load64(a + 16) | load64(a + 24)) == 0 {
        return 1;
    }
    return 0;
}

// ---- set-up ------------------------------------------------------------------

// A Transfer log's constant bytes at p (157: [0xf8 155, 0x94 address,
// [0xf8 99, 0xa0 topic, 0xa0 from, 0xa0 to], 0xa0 amount]).
@span(p, 157) fn xe_rt_xlog(p: u64) -> u64 {
    store8(p, 0xf8);
    store8(p + 1, 155);
    store8(p + 2, 0x94);
    store8(p + 23, 0xf8);
    store8(p + 24, 99);
    store8(p + 25, 0xa0);
    hd_copy(p + 26, mem_sl(xe_sbm(), XE_SB, XB_TOPIC, 32), 32);
    store8(p + 58, 0xa0);
    store8(p + 91, 0xa0);
    store8(p + 124, 0xa0);
    return 0;
}

// transferWithMemo's receipt tail: the length, the bloom's header, the log
// list's (504 bytes), then Transfer(from, to, amount) by the token,
// TransferWithMemo by the token at 427 (190: [0xf8 188, 0x94 address,
// [0xf8 132, 0xa0 topic, 0xa0 from, 0xa0 to, 0xa0 memo], 0xa0 amount]) and
// the fee's Transfer at 617, the order exec_tx's are in (node/pc_tip20.tl
// np_t20_xfer_tail emits TransferWithMemo after Transfer; hd_logs_build
// appends the fee log after the call's).
fn xe_rt2_init() -> u64 {
    let b = xe_rt2m();
    hd_zero(b, XE_RT2);
    store64(b, XE_RT2 - 8);
    store8(b + 8, 0xb9);
    store8(b + 9, 1);
    store8(b + 10, 0);
    store8(b + 267, 0xf9);
    store8(b + 268, 1);
    store8(b + 269, 0xf8);
    xe_rt_xlog(mem_sl(b, XE_RT2, 270, 157));
    let m = mem_sl(b, XE_RT2, 427, 190);
    store8(m, 0xf8);
    store8(m + 1, 188);
    store8(m + 2, 0x94);
    store8(m + 23, 0xf8);
    store8(m + 24, 132);
    store8(m + 25, 0xa0);
    hd_copy(m + 26, mem_sl(xe_sbm(), XE_SB, XB_MTOPIC, 32), 32);
    store8(m + 58, 0xa0);
    store8(m + 91, 0xa0);
    store8(m + 124, 0xa0);
    store8(m + 157, 0xa0);
    xe_rt_xlog(mem_sl(b, XE_RT2, 617, 157));
    return 0;
}

// The receipt tail's constant bytes (node/handler.tl hd_logs_build's
// layout): its length, the bloom's string header, the log list's header,
// two Transfer logs' headers and topic.
fn xe_rt_init() -> u64 {
    let b = xe_rtm();
    hd_zero(b, XE_RT);
    store64(b, XE_RT - 8);
    store8(b + 8, 0xb9);
    store8(b + 9, 1);
    store8(b + 10, 0);
    store8(b + 267, 0xf9);
    store8(b + 268, 1);
    store8(b + 269, 0x3a);
    xe_rt_xlog(mem_sl(b, XE_RT, 270, 157));
    xe_rt_xlog(mem_sl(b, XE_RT, 427, 157));
    xe_rt2_init();
    return 0;
}

// The decimal value of environment variable key (klen bytes with its '='),
// 0 when unset.
@trusted("node/import.tl imp_env (@legacy): reads /proc/self/environ once into its own mapping and parses the value of the key's klen bytes (a global byte array of the caller's)") fn xe_getenv(key: u64, klen: u64) -> u64 {
    return imp_env(key, klen, 0);
}

// TL_XE and the arenas, once (from xe_seed or after the genesis).
fn xe_init() -> u64 {
    if xe_ready == 1 {
        return 0;
    }
    xe_ready = 1;
    xe_mode = xe_getenv(bufaddr(xe_k1), 6);
    if xe_mode == 4 {
        xe_mode = 3;
        xe_x4 = 1;
    }
    xe_gcap = XE_RUNMAX;
    if xe_mode == 0 {
        return 0;
    }
    // xe runs only in the plain build branch (node/import.tl imp_execute1's
    // xok): no TL_PAR workers. The validator defaults them to a quarter of
    // its CPUs (val_glue vg_par_default), so xe mode drops that default; an
    // explicit TL_PAR= in the environment still wins, and turns xe off.
    imp_px_dflt = 0;
    xi_init();
    let s = xe_sbm();
    hd_zero(s, XE_SB);
    let tp = mem_sl(s, XE_SB, XB_TOPIC, 32);
    hd_put64be(tp, 0xddf252ad1be2c89b);
    hd_put64be(tp + 8, 0x69c2b068fc378daa);
    hd_put64be(tp + 16, 0x952ba7f163c4a116);
    hd_put64be(tp + 24, 0x28f55a4df523b3ef);
    xe_tbloom = xi_bloom(tp, 32);
    // TransferWithMemo(address,address,uint256,bytes32)
    let mt = mem_sl(s, XE_SB, XB_MTOPIC, 32);
    hd_put64be(mt, 0x57bc7354aa85aed3);
    hd_put64be(mt + 8, 0x39e000bccffabbc5);
    hd_put64be(mt + 16, 0x29466af35f0772c8);
    hd_put64be(mt + 24, 0xf8ee1145927de7f0);
    xe_mbloom = xi_bloom(mt, 32);
    xe_rt_init();
    // the seen table's pages faulted in now, before the clock: the kernel
    // touches two random cells a transaction (a page fault each on first
    // touch, about 1 us a transaction over the bench's 48,000 otherwise).
    // Not the expiries after it: those are by ring slot, touched near the
    // pointer only and released behind it (xe_rel)
    let mm = xe_mm();
    let pg = 0;
    while pg < 16384 fuel 16384 {    // XE_SCAP * 8 / 4096
        store8(mm + XE_SEEN + 4096 * pg, 0);
        pg = pg + 1;
    }
    let mi = xe_misc();
    store64(mi + XM_PARTS, XP_FEE | XP_XFER | XP_NONCE);
    store64(mi + XM_FM, xi_fm);
    xe_run = 1;
    return 0;
}

// An F line's address (node_build nb_fund): indexed before the clock.
@span(a20, 20) fn xe_seed(a20: u64) -> u64 {
    xe_init();
    if xe_mode != 0 {
        xi_get(a20);
    }
    return 0;
}

// ---- the block ---------------------------------------------------------------

// imp_execute1, once its transactions' senders and hd_ftk's hashes are
// known and the block is open (ok: 1 for the plain build branch, where
// exec's write-back is batched); the receipts xe put first (TL_XE=3's hot
// segment), else 0. xe runs on T12 to T15 outside zones. For
// this shape T14 and T15 change one thing (node/handler.tl hd_aa's T14
// validate_state): a sender whose account has a configuration commitment
// (TIP-1111) cannot sign with its root key (RootKeyRetired), which xe_acc
// leaves to the generic path (XF_SLOW). The configurable roles' gas
// (hd_t14_roles, hd_ca_role) is 0 without a fee payer, keychain, key
// authorization or configurable signature, which admission refuses, and
// the call, fee and nonce steps are unchanged.
@span(env, BE_SIZE) fn xe_block_begin(t0: u64, n: u64, env: u64, ok: u64) -> u64 {
    xe_init();                       // the node calls no xe_init of its own: TL_XE is read here on first use
    xe_act = 0;
    xe_in = 0;
    xe_wrote = 0;
    xe_blk = 0;
    if xe_mode == 3 {
        // TL_XE=3 (src-tl/xe/xe_x3.tl): the pipeline's hot segment, which
        // the kernel ran ahead of this block's transactions, into the state
        // with its receipts first: the import's first receipt index
        return xe_hot_put(ok, env);
    }
    xe_bwhy = 1;
    if xe_mode == 0 || ok != 1 || n == 0 || n > IMP_MAX_TX {
        return 0;
    }
    xe_bwhy = 2;
    if hd_ftk_n != n || hd_ftk_t0 != t0 {
        return 0;
    }
    let hf = hf_load(env + BE_HARDFORK);
    let fk = na_tempo(hf);
    xe_bwhy = 3;
    if fork_before(fk, Fork.T12) || fork_after(fk, Fork.T15) {
        return 0;
    }
    xe_bwhy = 4;
    if gas_zone != 0 {
        return 0;
    }
    xe_bwhy = 5;
    if hf_num(hf) >= 4294967296 {
        return 0;
    }
    xe_bwhy = 0;
    xe_fk = fk;
    gas_set_fork(FORK_OSAKA, fk);
    xe_t0 = t0;
    xe_bn = n;
    xe_now = load64(env + BE_TIMESTAMP);
    xe_bf = load64(env + BE_BASE_FEE);
    xe_bgl = load64(env + BE_GAS_LIMIT);
    xe_chain = load64(env + BE_CHAIN_ID);
    let s = xe_sbm();
    let cb = mem_sl(s, XE_SB, XB_CB, 32);
    let cn = mem_sl(s, XE_SB, XB_V2, 32);
    xi_pad(cn, env + BE_COINBASE);
    if xi_eqw(cn, cb) == 0 || xe_hvt == 0 {
        hd_copy(cb, cn, 32);
        xi_map(mem_sl(s, XE_SB, XB_VTK, 32), cb, HD_FM_VALIDATOR);
        xi_map(mem_sl(s, XE_SB, XB_CK, 32), cb, HD_FM_COLLECTED);
        xe_hvt = 0;
        let t = 0;
        while t < XE_NTOK fuel XE_NTOK {
            store64(xi_trec(t) + XT_CBOK, 0);
            t = t + 1;
        }
    }
    let mi = xe_misc();
    store64(mi + XM_NOW, xe_now);
    store64(mi + XM_BASEFEE, xe_bf);
    store64(mi + XM_GASLIM, xe_bgl);
    xe_blk = 1;
    return 0;
}

// ---- admission -------------------------------------------------------------

// The pass reasons (xe_summary's xe_why=<code>:<count>,...), one count per
// transaction xe passed to exec_tx:
//   1 not the plain build branch (TL_PAR, sub-blocks, deferred roots, ...)
//   2 no replay hashes for the block (hd_ftk_block did not run on it)
//   3 the fork (below T12, past T15), 4 a zone, 5 the block's timestamp,
//     base fee or hardfork past the kernel's words
//   11-30 xe_admit's checks in their order (11 the pool slot, 12 not a 0x76
//     transaction, 13 the chain id or a valid_after, 14 a fee payer, key
//     authorization, authorization list or access list, 15 the signature or
//     the fee fields' width, 16-17 not the expiring nonce key, 18 not one
//     call, 19 the call's target or calldata length, 20 not a TIP-20, 21-22
//     a value, 23 the calldata length, 24 transfer's selector, 25
//     transferWithMemo's, 26 the recipient or amount word, 27-28 the fee
//     token, 29 the gas cap, 30 no replay hash for this sender)
//   41 the gather: the pool slot (31-35 below);
//     (the fee fields: 35)
//     42 a token id past XE_NTOK; 43 the accounts' facts or the fee side;
//     44 a balance (or the gather's balance list is full); 45 a stored fee
//     token preference (user_tokens); 46 seen[h] nonzero; 47 the ring or an
//     evicted entry; 48 the ring pointer
//   50 + the kernel's status for the transaction it stopped at (51 a
//     revert, 52-57 invalid: price, gas, time, fee, replay, the ring full;
//     58 XeStat.Slow with no case), and for XeStat.Slow 100 + its case (1-20,
//     src-tl/xe/xe_kern.tl xe_out's list: 106-109 the fee part, 110-115
//     the call's configs and flags, 116-118 TIP-1060 and overflow, 119 gas)
//   the gather's 41 splits into 31 the calldata length, 32 the sender's
//     account index, 33 the recipient's, 34 the sender is the recipient,
//     35 the fee fields' width (41 is left for the pool slot)
const XE_NWHY = 128;
var xe_why: [u64; 128];
var xe_awhy: u64;      // xe_admit's last refusal
var xe_gwhy: u64;      // the gather's
var xe_kst: XeStat;      // the kernel's status for the transaction it stopped at
var xe_ksub: u64;      // its XeStat.Slow case (xe_kern.tl xe_out's list)

@total fn xe_no(c: u64) -> u64 {
    xe_awhy = c;
    return 0;
}

@total fn xe_gno(c: u64) -> u64 {
    xe_gwhy = c;
    return 0;
}

// XeStat.Slow's case for run transaction i, the kernel's code sub refined: the
// record, fee and call checks store their group's first code (1, 6, 10),
// and xe_kern.tl's xe_slow_rec, xe_slow_fee and xe_slow_xfer say which from
// the same inputs (the kernel wrote nothing for the transaction, so the
// arenas are as it read them).
@span(mm, XE_BYTES) @pre(i < XE_RUNMAX) fn xe_slow_case(mm: u64, i: u64, sub: u64) -> u64 {
    if sub != 1 && sub != 6 && sub != 10 {
        return sub;
    }
    let r = xe_rec(i);
    let a0 = load64(r + XR_IDX);
    let s = a0 & 4294967295;
    let t = a0 >> 32;
    let a1 = load64(r + XR_COLF);
    let tok = a1 & 65535;
    let ftk = (a1 >> 16) & 65535;
    let xf = a1 >> 32;
    if sub == 1 {
        return xe_slow_rec(s, t, tok, ftk, xf, (xf >> XR_K_SHIFT) & 15);
    }
    if s >= XE_MAXA || t >= XE_MAXA || tok >= XE_NTOK || ftk >= XE_NTOK {
        return sub;
    }
    let mi = xe_misc();
    let fs = load8(xe_flg(s));
    if sub == 10 {
        return xe_slow_xfer(load64(mi + XM_CFG + 8 * tok), load8(xe_flg(t)), fs);
    }
    let gl = load64(r + XR_GAS);
    let maxf = load64(r + XR_MAXFEE);
    let prio = load64(r + XR_PRIO);
    let bf = load64(mi + XM_BASEFEE);
    let price = maxf;
    if prio <= maxf && bf <= maxf - prio {
        price = bf + prio;
    }
    return xe_slow_fee(xe_spend(gl, maxf), xe_spend(gl, price), load64(mi + XM_CFG + 8 * ftk), fs);
}

// The pass reason of a kernel status st (with its XeStat.Slow case sub).
@total fn xe_kwhy(st: XeStat, sub: u64) -> u64 {
    if st == XeStat.Slow && sub >= 1 && sub <= 27 {
        return 100 + sub;
    }
    return 50 + (st & 15);
}

// Reason c's count.
@total @pre(c < XE_NWHY) fn xe_why_at(c: u64) -> u64 {
    return xe_why[c];
}

// One transaction passed for reason c.
@total fn xe_pass1(c: u64) -> u64 {
    xe_npass = wadd(xe_npass, 1);
    if c < XE_NWHY {
        xe_why[c] = wadd(xe_why[c], 1);
    }
    return 0;
}

// Transaction k of the block (pool slot t) has the kernel's shape, from its
// fields and sender alone: a 0x76 transaction of this chain on the expiring
// nonce key, no valid_after, no fee payer, key authorization,
// authorization list or access list, a 65-byte secp256k1 signature (no
// keychain), fees below 2^64, one call with no value into a TIP-20:
// transfer(to, amount) (68 bytes of calldata) or transferWithMemo(to,
// amount, memo) (exactly 100: the kernel's XR_K_MEMO) with a clean
// recipient word and an amount below 2^128, the fee token named as a
// TIP-20 or left to the call's, a gas
// limit within the fork's cap, and hd_ftk's replay hash and seen key for
// this sender. Everything that depends on state is the gather's.
fn xe_admit(k: u64, t: u64) -> u64 {
    if t >= POOL || k >= IMP_MAX_TX || k >= HD_FTK_MAX {
        return xe_no(11);
    }
    if pool_k(t) != FieldKind.Tx || pool_o(t) != 0x76 {
        return xe_no(12);
    }
    let s = pool_v(t);
    if pool_v(fld(s, 0)) != xe_chain || pool_v(fld(s, 9)) != 0 {
        return xe_no(13);
    }
    if pool_p(fld(s, T_FEE_PAYER)) != 0 || pool_p(fld(s, T_KEYAUTH)) != 0 || pool_l(fld(s, T_AUTHS)) != 0 || pool_l(fld(s, 5)) != 0 {
        return xe_no(14);
    }
    if pool_l(fld(s, T_SIG)) != 65 || pool_l(fld(s, 1)) > 8 || pool_l(fld(s, 2)) > 8 {
        return xe_no(15);
    }
    let nk = fld(s, 6);
    if pool_l(nk) != 32 {
        return xe_no(16);
    }
    let nkb = pool_span(nk, 32);
    if (load64(nkb) & load64(nkb + 8) & load64(nkb + 16) & load64(nkb + 24)) != XE_U64 {
        return xe_no(17);
    }
    let cs = fld(s, 4);
    if pool_l(cs) != 1 {
        return xe_no(18);
    }
    let c = fld(cs, 0);
    let to = fld(c, 0);
    let vf = fld(c, 1);
    let df = fld(c, 2);
    let dl = pool_l(df);
    if pool_p(to) == 0 || pool_l(to) != 20 || (dl != 68 && dl != 100) {
        return xe_no(19);
    }
    if hd_is_tip20(pool_span(to, 20)) == 0 {
        return xe_no(20);
    }
    let vl = pool_l(vf);
    if vl > 32 {
        return xe_no(21);
    }
    if vl != 0 {
        if hd_iszero(pool_span(vf, vl), vl) == 0 {
            return xe_no(22);
        }
    }
    if dl < 68 || dl > 100 {
        return xe_no(23);
    }
    let d = mem_sl(pool_span(df, dl), dl, 0, 68);
    if dl == 68 {
        if load8(d) != 0xa9 || load8(d + 1) != 0x05 || load8(d + 2) != 0x9c || load8(d + 3) != 0xbb {
            return xe_no(24);
        }
    } else if load8(d) != 0x95 || load8(d + 1) != 0x77 || load8(d + 2) != 0x7d || load8(d + 3) != 0x59 {
        return xe_no(25);                    // transferWithMemo
    }
    // the recipient word's top 12 bytes, the amount's top 16
    if load64(d + 4) != 0 || (load64(d + 12) & 0xffffffff) != 0 || load64(d + 36) != 0 || load64(d + 44) != 0 {
        return xe_no(26);
    }
    let ft = fld(s, T_FEE_TOKEN);
    if pool_p(ft) != 0 {
        if pool_l(ft) != 20 {
            return xe_no(27);
        }
        if hd_is_tip20(pool_span(ft, 20)) == 0 {
            return xe_no(28);
        }
    }
    let cap = gp(GP_TX_GAS_CAP);
    if cap != 0 && pool_v(fld(s, 3)) > cap {
        return xe_no(29);
    }
    let r = hd_ftk_rec(k);
    if load64(r + 120) != hd_ftk_ser || hd_eqs(mem_sl(r, HD_FTK_REC, 96, 20), imp_sender_at(k), 20) == 0 {
        return xe_no(30);
    }
    return 1;
}

// The admitted transactions from k on, at most xe_gcap (XE_RUNMAX).
fn xe_detect(k: u64) -> u64 {
    let m = 0;
    let cap = xe_gcap;
    if cap > XE_RUNMAX || cap == 0 {
        cap = XE_RUNMAX;
    }
    while m < cap && k + m < xe_bn fuel XE_RUNMAX {
        if xe_admit(k + m, wadd(xe_t0, k + m)) == 0 {
            return m;
        }
        m = m + 1;
    }
    return m;
}

// ---- the gather --------------------------------------------------------------

// Token t's config for this run: the kernel's XC_PLAIN (an initialized
// token, not paused, unbound in the registry, legacy policy 1) and XC_FEE
// (a USD token, not paused, unbound, policy 1, the coinbase's validator
// token), read once a run.
@pre(t < XE_NTOK) fn xe_tcfg(t: u64) -> u64 {
    let r = xi_trec(t);
    if load64(r + XT_RUN) == xe_run {
        return load64(r + XT_CFG);
    }
    let s = xe_sbm();
    let v = mem_sl(s, XE_SB, XB_V, 32);
    let k = mem_sl(s, XE_SB, XB_K, 32);
    let a = r + 12;
    let ok = 1;
    let cd = xn_acct(a, mem_sl(s, XE_SB, XB_ACC, 64));
    let plain = 1;
    if cd == XE_U64 || (cd & 1) == 0 {
        plain = 0;                   // no code: uninitialized (the call reverts)
    }
    hd_u64_32(k, HD_T20_PAUSED);
    if xn_rd(a, k, load64(r + XT_HPAU), v) == 0 || xe_w32z(v) == 0 {
        ok = 0;                      // paused
    }
    store64(r + XT_HPAU, xn_find(a, k));
    let reg = xi_fixa(XFA_REG) + 12;
    if xn_rd(reg, r + XT_BIND, load64(r + XT_HBIND), v) == 0 || load8(v + 23) != 0 {
        ok = 0;                      // bound to a registry policy
    }
    hd_u64_32(k, 7);
    if xn_rd(a, k, load64(r + XT_HS7), v) == 0 || hd_iszero(v + 4, 7) == 0 || load8(v + 11) != 1 {
        ok = 0;                      // not policy 1 (allow all)
    }
    store64(r + XT_HS7, xn_find(a, k));
    let fee = ok;
    hd_u64_32(k, HD_T20_CURRENCY);
    if xn_rd(a, k, load64(r + XT_HCUR), v) == 0 || load8(v + 31) != 6 || load8(v) != 0x55 || load8(v + 1) != 0x53 || load8(v + 2) != 0x44 {
        fee = 0;                     // not "USD"
    }
    store64(r + XT_HCUR, xn_find(a, k));
    // validator_tokens[coinbase] names it (zero: pathUSD)
    let fm = xi_fixa(XFA_FM) + 12;
    let vk = mem_sl(s, XE_SB, XB_VTK, 32);
    if xn_rd(fm, vk, xe_hvt, v) == 0 {
        fee = 0;
    } else if xe_w32z(v) == 1 {
        if xi_eqw(r, xi_fixa(XFA_PATH)) == 0 {
            fee = 0;
        }
    } else if hd_iszero(v, 12) == 0 || hd_eqs(v + 12, a, 20) == 0 {
        fee = 0;
    }
    let c = 0;
    if ok == 1 && plain == 1 {
        c = XC_PLAIN;
    }
    if fee == 1 {
        c = c | XC_FEE;
    }
    store64(r + XT_CFG, c);
    store64(r + XT_RUN, xe_run);
    store64(xe_misc() + XM_CFG + 8 * t, c);
    return c;
}

// Account i's facts for this run into its kernel flags byte: its static
// flags, XF_SLOW unless its account exists with a nonce, no code (the
// lanes' sender; xe asks it of every account it touches), XF_POLICY when a
// receive policy is set for it. 1 when the state answered.
@pre(i < XI_MAX) fn xe_acc(i: u64) -> u64 {
    let r = xi_rec(i);
    if load64(r + XA_RUN) == xe_run {
        return 1;
    }
    let s = xe_sbm();
    let fl = load64(r + XA_SFL) & 255;
    if fl == 0 {
        let cd = xn_acct(r + 12, mem_sl(s, XE_SB, XB_ACC, 64));
        if cd == XE_U64 {
            return 0;
        }
        // code: the generic path's. An account with no record at all (a
        // holder whose balances are only TIP-20 storage, as txgen's senders
        // and recipients drawn from the bloat dump) is xe's: an expiring
        // nonce 0x76 transaction bumps no account nonce and charges no
        // NewAccountCost (handler.tl hd_aa: HD_EXP_GAS; NewAccountCost only
        // for nonce key 0 or a CREATE), the fee and the transfer touch only
        // the tokens' storage, and touching an account with no record writes
        // none. An existing account with nonce 0 and no code (empty) stays
        // the generic path's (EIP-161's touched-empty rules).
        if (cd & 1) != 0 {
            fl = XF_SLOW;
        } else if (cd >> 1) == 0 && xn_exists(r + 12) == 1 {
            fl = XF_SLOW;
        }
        let v = mem_sl(s, XE_SB, XB_V, 32);
        if xn_rd(xi_fixa(XFA_REG) + 12, r + XA_PKEY, load64(r + XA_HP), v) == 0 {
            return 0;
        }
        if load8(v + 31) != 0 {
            fl = fl | XF_POLICY;
        }
        // from T14 an account with a configuration commitment has its root
        // key retired (node/handler.tl hd_aa: RootKeyRetired for a sender
        // signing with it, tempo.tl tp_root_key_retired): the generic path's
        if fork_at(xe_fk, Fork.T14) {
            if xn_cc(r + 12, v) == 0 {
                return 0;
            }
            if xe_w32z(v) == 0 {
                fl = fl | XF_SLOW;
            }
        }
    }
    store8(xe_flg(i), fl);
    store64(r + XA_RUN, xe_run);
    return 1;
}

// Account i's balance in token t into its kernel cell, once a run, the
// value kept in the gather list for the write-back. 1 when done; 0 when
// the list is full or the state did not answer. A balance of 2^128 or more
// marks the account XF_WIDE (the kernel's generic case); for the fee
// manager it turns token t's fee config off.
@pre(t < XE_NTOK && i < XI_MAX) fn xe_bal(t: u64, i: u64) -> u64 {
    let r = xi_rec(i);
    if load64(r + XA_RB + 8 * t) == xe_run {
        return 1;
    }
    let n = xe_gn;
    if n >= XE_GMAX {
        return 0;
    }
    let tr = xi_trec(t);
    let v = mem_sl(xe_sbm(), XE_SB, XB_V, 32);
    let h = load64(r + XA_HB + 8 * t);
    if h == 0 {
        h = xn_find(tr + 12, r + XA_BKEY);
        store64(r + XA_HB + 8 * t, h);
    }
    if xn_rd(tr + 12, r + XA_BKEY, h, v) == 0 {
        return 0;
    }
    let lo = bswap(load64(v + 24));
    let hi = bswap(load64(v + 16));
    if (load64(v) | load64(v + 8)) != 0 {
        lo = 0;
        hi = 0;
        let f = xe_flg(i);
        store8(f, load8(f) | XF_WIDE);
        if i == xi_fm {
            store64(tr + XT_CFG, load64(tr + XT_CFG) & XC_PLAIN);
            store64(xe_misc() + XM_CFG + 8 * t, load64(tr + XT_CFG));
        }
    }
    let c = xe_cell(t, i);
    store64(c, lo);
    store64(c + 8, hi);
    let g = mem_sl(xe_gm(), XE_GB, 32 * n, 32);
    store64(g, t | (i << 8));
    store64(g + 8, lo);
    store64(g + 16, hi);
    store64(g + 24, 0);
    xe_gn = n + 1;
    store64(r + XA_RB + 8 * t, xe_run);
    return 1;
}

// Fee token t's side for this run: the fee manager's balance and
// collected_fees[coinbase][t] (XM_COLL), once. 1 when done.
@pre(t < XE_NTOK) fn xe_fee(t: u64) -> u64 {
    let tr = xi_trec(t);
    if load64(tr + XT_FRUN) == xe_run {
        return 1;
    }
    let fm = xi_fm;
    if fm >= XI_MAX {
        return 0;
    }
    if xe_acc(fm) == 0 || xe_bal(t, fm) == 0 {
        return 0;
    }
    let s = xe_sbm();
    if load64(tr + XT_CBOK) == 0 {
        hd_copy(tr + XT_CB, mem_sl(s, XE_SB, XB_CB, 32), 32);
        // collected_fees[coinbase][t] = keccak256(pad32(t) . keccak256(pad32(coinbase) . u(2)))
        let p = mem_sl(xi_fixm(), XF_B, XFA_PRE, 64);
        hd_copy(p, tr, 32);
        hd_copy(p + 32, mem_sl(s, XE_SB, XB_CK, 32), 32);
        keccak256(p, 64, tr + XT_COLL);
        store64(tr + XT_HCOLL, 0);
        store64(tr + XT_CBOK, 1);
    }
    let v = mem_sl(s, XE_SB, XB_V, 32);
    let fma = xi_fixa(XFA_FM) + 12;
    if xn_rd(fma, tr + XT_COLL, load64(tr + XT_HCOLL), v) == 0 {
        return 0;
    }
    store64(tr + XT_HCOLL, xn_find(fma, tr + XT_COLL));
    let lo = bswap(load64(v + 24));
    let hi = bswap(load64(v + 16));
    if (load64(v) | load64(v + 8)) != 0 {
        lo = 0;
        hi = 0;
        store64(tr + XT_CFG, load64(tr + XT_CFG) & XC_PLAIN);   // past u128: the generic path
        store64(xe_misc() + XM_CFG + 8 * t, load64(tr + XT_CFG));
    }
    let cl = mem_sl(xe_misc(), 512, XM_COLL + 16 * t, 16);
    store64(cl, lo);
    store64(cl + 8, hi);
    store64(tr + XT_CLO, lo);
    store64(tr + XT_CHI, hi);
    store64(tr + XT_FRUN, xe_run);
    return 1;
}

// Pass 1, transaction i of the run (block transaction k = xe_k0 + i): its
// kernel record, its accounts, tokens and balances, user_tokens[sender]
// when it names no fee token (must be zero: the lanes' inferred token),
// seen[h] (must be zero: a hash the state has seen is the generic path's).
// 1 when it joins the run.
@pre(i < XE_RUNMAX) fn xe_g1(k: u64, i: u64) -> u64 {
    let t = wadd(xe_t0, k);
    if t >= POOL || k >= IMP_MAX_TX || k >= HD_FTK_MAX {
        return xe_gno(41);
    }
    let s = pool_v(t);
    let cs = fld(s, 4);
    let c = fld(cs, 0);
    let df = fld(c, 2);
    let dl = pool_l(df);
    if (dl != 68 && dl != 100) || dl < 68 || dl > 100 {
        return xe_gno(31);
    }
    let dfull = pool_span(df, dl);
    let d = mem_sl(dfull, dl, 0, 68);
    let tok20 = pool_span(fld(c, 0), 20);
    let snd = imp_sender_at(k);
    let si = xi_get(snd);
    let ti = xi_get(d + 16);
    if si >= XI_MAX {
        return xe_gno(32);
    }
    if ti >= XI_MAX {
        return xe_gno(33);
    }
    if si == ti {
        return xe_gno(34);
    }
    let tok = xi_tokid(tok20);
    let ftk = tok;
    let ft = fld(s, T_FEE_TOKEN);
    let named = pool_p(ft);
    if named != 0 {
        if pool_l(ft) != 20 {
            return xe_gno(42);
        }
        ftk = xi_tokid(pool_span(ft, 20));
    }
    if tok >= XE_NTOK || ftk >= XE_NTOK {
        return xe_gno(42);
    }
    xe_tcfg(tok);
    xe_tcfg(ftk);
    if xe_acc(si) == 0 || xe_acc(ti) == 0 || xe_fee(ftk) == 0 {
        return xe_gno(43);
    }
    if xe_bal(ftk, si) == 0 || xe_bal(tok, si) == 0 || xe_bal(tok, ti) == 0 {
        return xe_gno(44);
    }
    let sv = mem_sl(xe_sbm(), XE_SB, XB_V, 32);
    if named == 0 {
        let sr = xi_rec(si);
        if load64(sr + XA_URUN) != xe_run {
            if xn_rd(xi_fixa(XFA_FM) + 12, sr + XA_UKEY, load64(sr + XA_HU), sv) == 0 {
                return xe_gno(45);
            }
            store64(sr + XA_UNZ, 1 - xe_w32z(sv));
            store64(sr + XA_URUN, xe_run);
        }
        if load64(sr + XA_UNZ) != 0 {
            return xe_gno(45);                // a stored fee token preference
        }
    }
    let hr = hd_ftk_rec(k);
    let x = xe_ts(i);
    hd_copy(x + XNB_SEEN, mem_sl(hr, HD_FTK_REC, 64, 32), 32);
    if xn_rd(xi_fixa(XFA_NM) + 12, x + XNB_SEEN, 0, sv) == 0 || xe_w32z(sv) == 0 {
        return xe_gno(46);
    }
    // the record (src-tl/xe/xe_kern.tl xe_tx's comment)
    let r = xe_rec(i);
    let gl = pool_v(fld(s, 3));
    let pf = fld(s, 1);
    let mf = fld(s, 2);
    let pl = pool_l(pf);
    let ml = pool_l(mf);
    if pl > 8 || ml > 8 {
        return xe_gno(35);
    }
    let prio = 0;
    if pl > 0 {
        prio = xe_be(pool_span(pf, pl), pl);
    }
    let maxf = 0;
    if ml > 0 {
        maxf = xe_be(pool_span(mf, ml), ml);
    }
    let vb = pool_v(fld(s, 8));
    let tokens = hd_ft_tokens(dfull, dl);  // the memo's bytes too
    let intr = wadd(wadd(gp(GP_TX), wmul(tokens, gp(GP_TX_DATA_ZERO))), HD_EXP_GAS);
    let floor = 0;
    if gp(GP_TX_FLOOR_PER_TOKEN) != 0 {
        floor = wadd(gp(GP_TX), wmul(gp(GP_TX_FLOOR_PER_TOKEN), tokens));
    }
    // the decoded record (XR, src-tl/xe/xe_rec.tl) as admission leaves
    // it in its pool: the kernel's layout in the node; intrinsic gas the
    // larger of the two, as the front worker writes it; the call's kind
    // (transferWithMemo: its memo word kept for the receipt)
    let kind = XR_K_TRANSFER;
    if dl == 100 {
        kind = XR_K_MEMO;
        hd_copy(x + XNB_MEMO, dfull + 68, 32);
    }
    store64(x + XNB_KIND, kind);
    let ig = intr;
    if floor > ig {
        ig = floor;
    }
    xr_set_idx(r, si, ti);
    xr_set_colf(r, tok, ftk, XR_F_HOT | XR_F_SENDER | XR_F_ADMIT | (kind << XR_K_SHIFT));
    store64(r + XR_GAS, gl);
    store64(r + XR_VB, vb);
    store64(r + XR_MAXFEE, maxf);
    store64(r + XR_PRIO, prio);
    store64(r + XR_AMT, bswap(load64(d + 60)));
    store64(r + XR_AMT + 8, bswap(load64(d + 52)));
    xr_set_len(r, dl, ig);
    store64(r + XR_VA, 0);
    hd_copy(r + XR_REPLAY, mem_sl(hr, HD_FTK_REC, 0, 32), 32);
    store64(xe_resc(i), XeStat.Slow);
    store64(x + XNB_FL, 0);
    store64(x + XNB_VB, vb);
    return 1;
}

// keccak256_many over the m messages whose srcs, lens and dsts are in the
// arrays (m <= XE_KB).
@pre(m <= XE_KB) fn xe_kmany(m: u64) -> u64 {
    if m == 0 {
        return 0;
    }
    let a = xe_kam();
    keccak256_many(m, a, a + 8 * XE_KB, a + 16 * XE_KB);
    return 0;
}

// Queues message j of the batch: n bytes at src into dst (32 bytes).
@pre(j < XE_KB) fn xe_kput(j: u64, src: u64, n: u64, dst: u64) -> u64 {
    let a = xe_kam();
    store64(a + 8 * j, src);
    store64(a + 8 * (XE_KB + j), n);
    store64(a + 8 * (2 * XE_KB + j), dst);
    return 0;
}

// Passes 2-5 over the m gathered transactions: the ring slots' keys
// (keccak256(u(pos) . u(2)), XE_KB at a time), the ring values (the hashes
// the run evicts) into the kernel's ring, the trie keys of the slots the
// run creates (seen[h], and ring[pos] where it was empty) with the evicted
// hashes' seen keys (a third message for a memo: its bloom bits), then
// their seen values into the kernel's seen table. The run ends before a
// transaction whose evicted entry does not fit a u64 (the generic path's
// rejection). Returns the transactions kept.
fn xe_gnonce(m: u64) -> u64 {
    if m > XE_RUNMAX {
        return 0;
    }
    let nm = xe_fixa_nm();
    let p0 = xe_ptr0;
    let i = 0;
    let j = 0;
    while i < m fuel XE_RUNMAX {
        if j >= XE_KB {
            xe_kmany(XE_KB);
            j = 0;
        }
        let x1 = xe_ts(i);
        let p = wadd(p0, i);
        if p >= XE_RN {
            p = wsub(p, XE_RN);
        }
        store64(x1 + XNB_POS, p);
        hd_u64_32(x1 + XNB_OLD, p);
        hd_u64_32(x1 + XNB_PRE, HD_RING);
        xe_kput(j, x1 + XNB_OLD, 64, x1 + XNB_RING);
        j = j + 1;
        i = i + 1;
    }
    if j <= XE_KB {
        xe_kmany(j);
    }
    let i2 = 0;
    while i2 < m fuel XE_RUNMAX {
        let x2 = xe_ts(i2);
        let p2 = load64(x2 + XNB_POS);
        if p2 >= XE_RN {
            return i2;
        }
        if xn_rd(nm, x2 + XNB_RING, 0, x2 + XNB_OLD) == 0 {
            return i2;
        }
        hd_copy(xe_ring(p2), x2 + XNB_OLD, 32);
        hd_u64_32(x2 + XNB_PRE, HD_SEEN);
        if xe_w32z(x2 + XNB_OLD) == 0 {
            store64(x2 + XNB_FL, 1);
        }
        i2 = i2 + 1;
    }
    // trie keys and evicted seen keys: two messages a transaction, a third
    // for a memo (its bloom bits)
    let i3 = 0;
    let j3 = 0;
    while i3 < m fuel XE_RUNMAX {
        if j3 + 3 > XE_KB {
            xe_kmany(j3);
            j3 = 0;
        }
        let x3 = xe_ts(i3);
        xe_kput(j3, x3 + XNB_SEEN, 32, x3 + XNB_STRIE);
        if load64(x3 + XNB_FL) == 0 {
            xe_kput(j3 + 1, x3 + XNB_RING, 32, x3 + XNB_RTRIE);
        } else {
            xe_kput(j3 + 1, x3 + XNB_OLD, 64, x3 + XNB_OSEEN);
        }
        j3 = j3 + 2;
        if load64(x3 + XNB_KIND) == XR_K_MEMO {
            xe_kput(j3, x3 + XNB_MEMO, 32, x3 + XNB_MDIG);
            j3 = j3 + 1;
        }
        i3 = i3 + 1;
    }
    if j3 <= XE_KB {
        xe_kmany(j3);
    }
    let mm = xe_mm();
    let v = mem_sl(xe_sbm(), XE_SB, XB_V, 32);
    let i4 = 0;
    while i4 < m fuel XE_RUNMAX {
        let x4 = xe_ts(i4);
        if load64(x4 + XNB_FL) == 1 {
            if xn_rd(nm, x4 + XNB_OSEEN, 0, v) == 0 || hd_iszero(v, 24) == 0 {
                return i4;
            }
            let ex = bswap(load64(v + 24));
            let p4 = load64(x4 + XNB_POS);
            if ex != 0 && p4 < XE_RN {
                xe_seen_put(mm, xe_ring(p4), p4, ex);
            }
        }
        i4 = i4 + 1;
    }
    return m;
}

@span(return, 20) fn xe_fixa_nm() -> u64 {
    return xi_fixa(XFA_NM) + 12;
}

// The gather of a run of m admitted transactions from block transaction
// k: the ring pointer, pass 1 per transaction (the run ends before the
// first that does not join), then the nonce passes. Returns the
// transactions gathered (xe_nm).
// budget: gather 1,400 ns/tx (5 shared vCPUs, direction only; docs/engine/xe_m1.md)
fn xe_gather(k: u64, m: u64) -> u64 {
    xe_run = wadd(xe_run, 1);
    xe_gn = 0;
    xe_nm = 0;
    if m > XE_RUNMAX {
        return 0;
    }
    let s = xe_sbm();
    let kp = mem_sl(s, XE_SB, XB_K, 32);
    let v = mem_sl(s, XE_SB, XB_V, 32);
    hd_u64_32(kp, HD_RING_PTR);
    xe_gwhy = 48;
    if xn_rd(xe_fixa_nm(), kp, xe_hptr, v) == 0 || hd_iszero(v, 24) == 0 {
        return 0;
    }
    xe_hptr = xn_find(xe_fixa_nm(), kp);
    let p = bswap(load64(v + 24));
    if p >= XE_RN {
        return 0;
    }
    xe_gwhy = 47;                    // xe_gnonce's (xe_g1 sets its own)
    xe_ptr0 = p;
    store64(xe_misc() + XM_PTR, p);
    let i = 0;
    while i < m fuel XE_RUNMAX {
        if xe_g1(k + i, i) == 0 {
            break;
        }
        i = i + 1;
    }
    let n = xe_gnonce(i);
    xe_nm = n;
    return n;
}

// ---- releasing the ring scratch ------------------------------------------------

// The pages of slots [a, b) (a <= b <= XE_RN) of the ring and the expiry
// column, rounded out to whole pages inside each (every byte there is
// scratch: a run writes its slots before the kernel reads them, and reads
// an expiry only through a seen cell, which the run empties).
@pre(a <= b && b <= XE_RN) fn xe_rel2(a: u64, b: u64) -> u64 {
    if a >= b || b > XE_RN || a > XE_RN {
        return 0;
    }
    let mm = xe_mm();
    let r0 = XE_RING + 4096 * ((32 * a) / 4096);
    let r1 = XE_RING + 4096 * ((32 * b + 4095) / 4096);
    if r1 > XE_SEEN {
        r1 = XE_SEEN;
    }
    if r0 < r1 {
        let rn = r1 - r0;
        let rp = mem_sl(mm, XE_BYTES, r0, rn);
        xo_dontneed(rp, rn);
    }
    let e0 = XE_EXP + 4096 * ((8 * a) / 4096);
    let e1 = XE_EXP + 4096 * ((8 * b + 4095) / 4096);
    if e1 > XE_MISC {
        e1 = XE_MISC;
    }
    if e0 < e1 {
        let en = e1 - e0;
        let ep = mem_sl(mm, XE_BYTES, e0, en);
        xo_dontneed(ep, en);
    }
    return 0;
}

// The span [xe_rla, xe_rle) released, wrapping at XE_RN.
fn xe_rel() -> u64 {
    if xe_rlon == 0 {
        return 0;
    }
    xe_rlon = 0;
    let a = xe_rla;
    let e = xe_rle;
    if a >= XE_RN || e > XE_RN {
        return 0;
    }
    xe_nrel = wadd(xe_nrel, 1);
    if a <= e {
        return xe_rel2(a, e);
    }
    xe_rel2(a, XE_RN);
    return xe_rel2(0, e);
}

// A run used slots [p0, p0 + m) (mod XE_RN): joined to the span, released
// when it reaches XE_RELN slots or the run does not follow it.
fn xe_rel_run(p0: u64, m: u64) -> u64 {
    if m == 0 || p0 >= XE_RN || m > XE_RUNMAX {
        return 0;
    }
    let e = p0 + m;
    if e >= XE_RN {
        e = e - XE_RN;
    }
    if xe_rlon == 1 {
        let gap = p0 + XE_RN - xe_rle;
        if gap >= XE_RN {
            gap = gap - XE_RN;
        }
        if gap > XE_RUNMAX {
            xe_rel();                // a jump (a rebuilt block, a rewind)
        }
    }
    if xe_rlon == 0 {
        xe_rlon = 1;
        xe_rla = p0;
    }
    xe_rle = e;
    let span = xe_rle + XE_RN - xe_rla;
    if span >= XE_RN {
        span = span - XE_RN;
    }
    if span >= XE_RELN {
        xe_rel();
    }
    return 0;
}

// ---- the kernel --------------------------------------------------------------

// The kernel over the gathered transactions until the first that is not a
// plain success (rejected, reverted, or the kernel's generic case): it
// wrote nothing for that one. Then the seen table back to empty (every
// cell the run made or left holds a hash in a ring slot of the run).
// Returns the transactions executed.
// budget: kernel 250 ns/tx (5 shared vCPUs, direction only)
fn xe_kernel(m: u64) -> u64 {
    if m > XE_RUNMAX {
        return 0;
    }
    let mm = xe_mm();
    let w = xe_wsm();
    let wo = 0;
    let e = 0;
    let i = 0;
    while i < m fuel XE_RUNMAX {
        if wo > XE_WSL_TX {
            wo = 0;
        }
        let r = xe_rec(i);
        let rc = xe_resc(i);
        wo = xe_tx1(mm, r, rc, w, wo);
        if (load64(rc) & 255) != XeStat.Ok {
            xe_kst = XeStat(load64(rc) & 255);
            xe_ksub = xe_slow_case(mm, i, load64(rc) >> 8);
            break;
        }
        e = i + 1;
        i = i + 1;
    }
    i = 0;
    while i < m fuel XE_RUNMAX {
        let p = load64(xe_ts(i) + XNB_POS);
        if p < XE_RN {
            let c = xe_seen_find(mm, xe_ring(p));
            if c != 0 && c <= XE_SCAP {
                xe_seen_del(mm, c - 1);
            }
        }
        i = i + 1;
    }
    xe_rel_run(xe_ptr0, m);          // the ring and expiry pages behind the pointer
    if tcx_bal() == 1 && e > 0 {
        // TL_XE_CANARY=1: the first recipient's balance one higher, every
        // run (a block the builder builds again runs it again)
        let ti = xr_recip_idx(xe_rec(0));
        let tok = xr_token_col(xe_rec(0));
        if ti < XE_MAXA && tok < XE_NTOK {
            let cc = xe_cell(tok, ti);
            store64(cc, wadd(load64(cc), 1));
        }
    }
    return e;
}

// Gather and run m transactions from block transaction k, timed: the
// transactions executed.
fn xe_go(k: u64, m: u64) -> u64 {
    let u0 = imp_now_us();
    let i0 = imp_ins_now();
    let n = xe_gather(k, m);
    let u1 = imp_now_us();
    let i1 = imp_ins_now();
    let e = xe_kernel(n);
    xe_ug = wadd(xe_ug, wsub(u1, u0));
    xe_ig = wadd(xe_ig, wsub(i1, i0));
    xe_uk = wadd(xe_uk, wsub(imp_now_us(), u1));
    xe_ik = wadd(xe_ik, wsub(imp_ins_now(), i1));
    return e;
}

// ---- the outputs -------------------------------------------------------------

// The 32 and 20 bytes at s to d (not overlapping).
@total @span(d, 32, s, 32) fn xe_cp32(d: u64, s: u64) -> u64 {
    store64(d, load64(s));
    store64(d + 8, load64(s + 8));
    store64(d + 16, load64(s + 16));
    store64(d + 24, load64(s + 24));
    return 0;
}

@total @span(d, 20, s, 20) fn xe_cp20(d: u64, s: u64) -> u64 {
    store64(d, load64(s));
    store64(d + 8, load64(s + 8));
    store64(d + 12, load64(s + 12));
    return 0;
}

// The receipt bloom of a transfer (m 0) or transferWithMemo (m 1) in token
// t with its fee in token f, but for its accounts' and memo's bits: the
// token, the topics, the fee token and the fee manager (account fm), the
// same in every such receipt, built once.
@span(return, 256) @pre(t < XE_NTOK && f < XE_NTOK && m < 2 && fm < XI_MAX) fn xe_bltp(t: u64, f: u64, m: u64, fm: u64) -> u64 {
    let j = (XE_NTOK * t + f) * 2 + m;
    let p = mem_sl(xe_bltm(), XE_BLTB, 256 * j, 256);
    if xe_bltv[j] == 0 {
        hd_bl_zero(p);
        hd_bl_bits(p, load64(xi_trec(t) + XT_BLOOM));
        hd_bl_bits(p, xe_tbloom);
        if m == 1 {
            hd_bl_bits(p, xe_mbloom);
        }
        hd_bl_bits(p, load64(xi_trec(f) + XT_BLOOM));
        hd_bl_bits(p, load64(xi_rec(fm) + XA_BLOOM));
        xe_bltv[j] = 1;
    }
    return p;
}

// The bloom indices of a keccak256 digest at h (xi_bloom's).
@total @span(h, 32) fn xe_bl3(h: u64) -> u64 {
    let b0 = ((load8(h) << 8) | load8(h + 1)) & 2047;
    let b1 = ((load8(h + 2) << 8) | load8(h + 3)) & 2047;
    let b2 = ((load8(h + 4) << 8) | load8(h + 5)) & 2047;
    return b0 | (b1 << 11) | (b2 << 22);
}

// Run transaction i's outputs as exec_tx leaves them (node/iface.tl): status,
// gas used, and its receipt tail (node/handler.tl hd_logs_build's layout:
// the bloom, then the logs Transfer(from, to, amount) by the token,
// for transferWithMemo TransferWithMemo(from, to, memo; amount) by the
// token, and Transfer(payer, fee manager, fee) by the fee token).
@pre(i < XE_RUNMAX) fn xe_take(i: u64) -> u64 {
    let r = xe_rec(i);
    let cw = load64(xe_resc(i));
    let si = xr_sender_idx(r);
    let ti = xr_recip_idx(r);
    let tok = xr_token_col(r);
    let ftk = xr_fee_col(r);
    let fm = xi_fm;
    if si >= XI_MAX || ti >= XI_MAX || tok >= XE_NTOK || ftk >= XE_NTOK || fm >= XI_MAX {
        rt_fatal(98); return 0;
    }
    let sr = xi_rec(si);
    let tr = xi_rec(ti);
    let fr = xi_rec(fm);
    let kr = xi_trec(tok);
    let fk = xi_trec(ftk);
    let x = xe_ts(i);
    if load64(x + XNB_KIND) == XR_K_MEMO {
        let b2 = xe_rt2m();
        let bl2 = b2 + 11;
        rlp_copy_s(bl2, xe_bltp(tok, ftk, 1, fm), 256);
        hd_bl_bits(bl2, load64(sr + XA_BLOOM));
        hd_bl_bits(bl2, load64(tr + XA_BLOOM));
        hd_bl_bits(bl2, xe_bl3(x + XNB_MDIG));
        let p2 = b2 + 270;
        xe_cp20(p2 + 3, kr + 12);
        xe_cp32(p2 + 59, sr);
        xe_cp32(p2 + 92, tr);
        xe_put128(p2 + 125, load64(r + XR_AMT), load64(r + XR_AMT + 8));
        let m2 = b2 + 427;
        xe_cp20(m2 + 3, kr + 12);
        xe_cp32(m2 + 59, sr);
        xe_cp32(m2 + 92, tr);
        xe_cp32(m2 + 125, x + XNB_MEMO);
        xe_put128(m2 + 158, load64(r + XR_AMT), load64(r + XR_AMT + 8));
        let q2 = b2 + 617;
        xe_cp20(q2 + 3, fk + 12);
        xe_cp32(q2 + 59, sr);
        xe_cp32(q2 + 92, fr);
        xe_put128(q2 + 125, xe_res_fee(xe_mm(), r, cw), 0);
        if_success = 1;
        if_gas_used = cw >> 8;
        if_rtail = b2;
        if_logs = b2 + 267;
        if_logs_len = XE_RT2 - 267;
        xe_ntx = wadd(xe_ntx, 1);
        xe_nmemo = wadd(xe_nmemo, 1);
        return 0;
    }
    let b = xe_rtm();
    let bl = b + 11;
    rlp_copy_s(bl, xe_bltp(tok, ftk, 0, fm), 256);
    hd_bl_bits(bl, load64(sr + XA_BLOOM));
    hd_bl_bits(bl, load64(tr + XA_BLOOM));
    let p = b + 270;
    xe_cp20(p + 3, kr + 12);
    xe_cp32(p + 59, sr);
    xe_cp32(p + 92, tr);
    xe_put128(p + 125, load64(r + XR_AMT), load64(r + XR_AMT + 8));
    let q = b + 427;
    xe_cp20(q + 3, fk + 12);
    xe_cp32(q + 59, sr);
    xe_cp32(q + 92, fr);
    xe_put128(q + 125, xe_res_fee(xe_mm(), r, cw), 0);
    if_success = 1;
    if_gas_used = cw >> 8;
    if_rtail = b;
    if_logs = b + 267;
    if_logs_len = XE_RT - 267;
    xe_ntx = wadd(xe_ntx, 1);
    return 0;
}

// ---- the write-back ----------------------------------------------------------

// The run's writes into the node state, the first n transactions of it
// executed (the kernel's arenas hold their final values): every balance
// cell that changed, collected_fees, the evicted seen entries zeroed, then
// each transaction's seen entry, ring slot (with the trie keys the gather
// hashed for the records they create) and the ring pointer. A slot written
// twice in the run is written once, its last value.
// budget: write-back 900 ns/tx (5 shared vCPUs, direction only)
fn xe_wb(n: u64) -> u64 {
    if n > XE_RUNMAX {
        return 0;
    }
    let s = xe_sbm();
    let v = mem_sl(s, XE_SB, XB_V, 32);
    let g = xe_gm();
    let gn = xe_gn;
    if gn > XE_GMAX {
        gn = XE_GMAX;
    }
    let q = 0;
    while q < gn fuel XE_GMAX {
        let e = mem_sl(g, XE_GB, 32 * q, 32);
        let w0 = load64(e);
        let t = w0 & 255;
        let i = w0 >> 8;
        if t < XE_NTOK && i < XI_MAX {
            let c = xe_cell(t, i);
            let lo = load64(c);
            let hi = load64(c + 8);
            if lo != load64(e + 8) || hi != load64(e + 16) {
                let r = xi_rec(i);
                xe_put128(v, lo, hi);
                let h = xn_wr(xi_trec(t) + 12, r + XA_BKEY, load64(r + XA_HB + 8 * t), v);
                if h == 0 {
                    rt_fatal(99); return 0;
                }
                store64(r + XA_HB + 8 * t, h);
            }
        }
        q = q + 1;
    }
    let fma = xi_fixa(XFA_FM) + 12;
    let t = 0;
    while t < XE_NTOK fuel XE_NTOK {
        let tr = xi_trec(t);
        if load64(tr + XT_FRUN) == xe_run {
            let cl = mem_sl(xe_misc(), 512, XM_COLL + 16 * t, 16);
            if load64(cl) != load64(tr + XT_CLO) || load64(cl + 8) != load64(tr + XT_CHI) {
                xe_put128(v, load64(cl), load64(cl + 8));
                let h = xn_wr(fma, tr + XT_COLL, load64(tr + XT_HCOLL), v);
                if h == 0 {
                    rt_fatal(99); return 0;
                }
                store64(tr + XT_HCOLL, h);
            }
        }
        t = t + 1;
    }
    let nm = xe_fixa_nm();
    let z = mem_sl(s, XE_SB, XB_Z, 32);
    let i1 = 0;
    while i1 < n && tcx_z() == 0 fuel XE_RUNMAX {
        let x1 = xe_ts(i1);
        if load64(x1 + XNB_FL) == 1 {
            if xn_wr(nm, x1 + XNB_OSEEN, 0, z) == 0 {
                rt_fatal(99); return 0;
            }
            xe_nev = wadd(xe_nev, 1);
        }
        i1 = i1 + 1;
    }
    let i2 = 0;
    while i2 < n fuel XE_RUNMAX {
        let x2 = xe_ts(i2);
        hd_u64_32(v, load64(x2 + XNB_VB));
        xn_offer(x2 + XNB_SEEN, x2 + XNB_STRIE);
        if xn_wr(nm, x2 + XNB_SEEN, 0, v) == 0 {
            rt_fatal(99); return 0;
        }
        if load64(x2 + XNB_FL) == 0 {
            xn_offer(x2 + XNB_RING, x2 + XNB_RTRIE);
        }
        if xn_wr(nm, x2 + XNB_RING, 0, xe_rec(i2) + XR_REPLAY) == 0 {
            rt_fatal(99); return 0;
        }
        i2 = i2 + 1;
    }
    let p = xe_ptr0 + n;
    if p >= XE_RN {
        p = p - XE_RN;
        xe_nwrap = wadd(xe_nwrap, 1);
    }
    hd_u64_32(v, p);
    let kp = mem_sl(s, XE_SB, XB_K, 32);
    hd_u64_32(kp, HD_RING_PTR);
    let h = xn_wr(nm, kp, xe_hptr, v);
    if h == 0 {
        rt_fatal(99); return 0;
    }
    xe_hptr = h;
    return 0;
}

// The run's writes for the transactions the loop took (xe_nt): its final
// values when it took them all, else the run gathered and executed again
// for that prefix alone (the node state is as the first gather read it:
// nothing ran in between), then the write-back.
fn xe_flush() -> u64 {
    xe_act = 0;
    let n = xe_nt;
    if n == 0 {
        return 0;
    }
    let u0 = imp_now_us();
    let i0 = imp_ins_now();
    if n < xe_ne {
        xe_nrerun = wadd(xe_nrerun, 1);
        if xe_go(xe_k0, n) != n {
            rt_fatal(98); return 0;          // the same input executes the same way
        }
    }
    xe_wb(n);
    xe_wrote = 1;
    xe_uw = wadd(xe_uw, wsub(imp_now_us(), u0));
    xe_iw = wadd(xe_iw, wsub(imp_ins_now(), i0));
    return 0;
}

// Before exec runs a transaction or ends the block: xe's run written back,
// and exec's per-block cache dropped when xe wrote since exec last ran
// (tempo.tl tp_cache_bound's reset: the batch is empty, flushed when xe
// took over), so exec reads xe's writes from the node state.
fn xe_leave() -> u64 {
    if xe_act == 1 {
        xe_flush();
    }
    if xe_wrote == 1 {
        let tm = tp_miss;
        tp_miss = 0;
        sx_reset();
        tp_miss = tm;
        xe_wrote = 0;
    }
    xe_in = 0;
    if xe_x4 == 1 {
        x4_leave();                  // TL_XE=4: the block's end to the sealer as soon as its receipts are kept (src-tl/xe/xe_x4.tl)
    }
    return 0;
}

// ---- the hook --------------------------------------------------------------

// Block transaction k (pool slot t): IfRes.Ok with exec_tx's outputs when xe
// ran it, else XE_PASS with xe's writes in the node state and exec's cache
// dropped (xe_leave), and the caller runs exec_tx.
@span(env, BE_SIZE) fn xe_run_tx(k: u64, t: u64, env: u64) -> u64 {
    if xe_blk == 0 {
        if xe_mode != 0 {
            xe_pass1(xe_bwhy);
        }
        return XE_PASS;
    }
    if xe_mode == 2 {
        return xe_sh_pre(k);
    }
    if xe_act == 1 {
        if k == xe_k0 + xe_nt && xe_nt < xe_ne && xe_nt < XE_RUNMAX {
            xe_take(xe_nt);
            xe_nt = xe_nt + 1;
            return IfRes.Ok;
        }
        // the transaction the kernel stopped at, after the loop took every
        // one before it: the state is the one the kernel refused it in, so
        // a new run would gather it only to stop there again
        let stop = 0;
        if k == xe_k0 + xe_nt && xe_nt == xe_ne && xe_ne < xe_nm {
            stop = 1;
        }
        let kst = xe_kst;
        let ksub = xe_ksub;
        xe_flush();
        if stop == 1 {
            xe_pass1(xe_kwhy(kst, ksub));
            xe_leave();
            return XE_PASS;
        }
    }
    let m = xe_detect(k);
    if m == 0 {
        xe_pass1(xe_awhy);
        xe_leave();
        return XE_PASS;
    }
    if xe_in == 0 {
        if tp_bat_flush() != IfRes.Ok {
            xe_pass1(1);
            return XE_PASS;
        }
        xe_in = 1;
    }
    let e = xe_go(k, m);
    if e == 0 {
        // the gather or the kernel refused the run's first transaction (a
        // ring that stays full refuses every one after it): the next runs
        // start with one transaction and double while they run whole, so a
        // refusal costs a run of one, not a gather of the rest of the block
        if xe_nm > 0 {
            xe_pass1(xe_kwhy(xe_kst, xe_ksub));
        } else {
            xe_pass1(xe_gwhy);
        }
        xe_gcap = 1;
        xe_leave();
        return XE_PASS;
    }
    if e == m && xe_gcap < XE_RUNMAX {
        xe_gcap = wmul(xe_gcap, 2);
        if xe_gcap > XE_RUNMAX {
            xe_gcap = XE_RUNMAX;
        }
    }
    xe_nruns = wadd(xe_nruns, 1);
    xe_act = 1;
    xe_k0 = k;
    xe_ne = e;
    xe_take(0);
    xe_nt = 1;
    return IfRes.Ok;
}

// Block transaction k is the next of xe's run (xe_run_tx takes it from the
// kernel's outputs): 1, else 0. Such a transaction is a TIP-20 payment
// (one call of transfer or transferWithMemo with exactly its static
// arguments, no access list, authorization list or key authorization:
// import.tl imp_is_payment) and not a sub-block's (its nonce key is the
// expiring one), so node/import.tl takes imp_px_meta's 16 | 4 for it
// without decoding it again (the shadow mode checks that answer).
@insns(28) @total fn xe_owns(k: u64) -> u64 {
    if xe_act == 1 && xe_mode == 1 && xe_nt < xe_ne && k == wadd(xe_k0, xe_nt) {
        return 1;
    }
    return 0;
}

// After exec_tx ran block transaction k with result s (the shadow mode's
// comparison).
fn xe_after(k: u64, s: u64) -> u64 {
    if xe_mode == 2 && xe_blk == 1 {
        return xe_sh_post(k, s);
    }
    return 0;
}

// a * s / n, 0 when n is 0.
@total fn xe_per(a: u64, s: u64, n: u64) -> u64 {
    if n == 0 {
        return 0;
    }
    return wmul(a, s) / n;
}

// The RESULT line's fields: transactions xe ran and passed, runs, and the
// gather, kernel and write-back time (ns) and instructions a transaction xe
// ran.
fn xe_summary() -> u64 {
    if xe_mode == 0 {
        return 0;
    }
    let n = xe_ntx;
    put(' '); put('x'); put('e'); put('='); put_num(xe_mode);
    put(' '); put('x'); put('e'); put('_'); put('t'); put('x'); put('='); put_num(xe_ntx);
    put(' '); put('x'); put('e'); put('_'); put('p'); put('a'); put('s'); put('s'); put('='); put_num(xe_npass);
    put(' '); put('x'); put('e'); put('_'); put('r'); put('u'); put('n'); put('s'); put('='); put_num(xe_nruns);
    put(' '); put('x'); put('e'); put('_'); put('r'); put('e'); put('r'); put('u'); put('n'); put('='); put_num(xe_nrerun);
    put(' '); put('x'); put('e'); put('_'); put('m'); put('e'); put('m'); put('o'); put('='); put_num(xe_nmemo);
    put(' '); put('x'); put('e'); put('_'); put('e'); put('v'); put('='); put_num(xe_nev);
    put(' '); put('x'); put('e'); put('_'); put('w'); put('r'); put('a'); put('p'); put('='); put_num(xe_nwrap);
    put(' '); put('x'); put('e'); put('_'); put('r'); put('e'); put('l'); put('='); put_num(xe_nrel);
    put(' '); put('x'); put('e'); put('_'); put('w'); put('h'); put('y'); put('=');
    let wc = 0;
    let wi = 0;
    while wi < XE_NWHY fuel XE_NWHY {
        let wv = xe_why_at(wi);
        if wv != 0 {
            if wc > 0 {
                put(',');
            }
            put_num(wi); put(':'); put_num(wv);
            wc = wadd(wc, 1);
        }
        wi = wi + 1;
    }
    if wc == 0 {
        put('-');
    }
    put(' '); put('x'); put('e'); put('_'); put('g'); put('_'); put('n'); put('s'); put('='); put_num(xe_per(xe_ug, 1000, n));
    put(' '); put('x'); put('e'); put('_'); put('k'); put('_'); put('n'); put('s'); put('='); put_num(xe_per(xe_uk, 1000, n));
    put(' '); put('x'); put('e'); put('_'); put('w'); put('_'); put('n'); put('s'); put('='); put_num(xe_per(xe_uw, 1000, n));
    if xe_ig != 0 {
        put(' '); put('x'); put('e'); put('_'); put('g'); put('_'); put('i'); put('n'); put('s'); put('='); put_num(xe_per(xe_ig, 1, n));
        put(' '); put('x'); put('e'); put('_'); put('k'); put('_'); put('i'); put('n'); put('s'); put('='); put_num(xe_per(xe_ik, 1, n));
        put(' '); put('x'); put('e'); put('_'); put('w'); put('_'); put('i'); put('n'); put('s'); put('='); put_num(xe_per(xe_iw, 1, n));
    }
    xe_sh_summary();
    return 0;
}
unitless xe_ts "the address of run transaction i's XE_TS-byte scratch (xe_tsm's), not a timestamp";
