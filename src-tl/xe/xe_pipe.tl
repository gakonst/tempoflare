// xe_pipe.tl: xe's block pipeline v0 (docs/engine/xe_intake.md section
// 2.2, stages 3-5): a proposal as a selection popped from the ready source
// (xe_src.tl), its execution behind one seam (xe_exec_run), a seal from
// the kept raw bytes and finalization by refs, on today's node: consensus,
// the candidate store (node/voter.tl vt_*), the overlay state
// (node/state_full.tl ovl_*), the receipts the RPC keeps and the hashes
// finalization takes out of the mempool are those node/propose.tl's
// pr_seal leaves, so finalization, the block store, the RPC and peers see
// a normal block. xg_propose is the whole proposal; the validator's glue
// (xe_glue.tl) and the offline builder (drivers/node_build_xe.tl) call it.
//
// One block, as the session XeBlock:
//   xe_sel_take    selection: refs popped from the ready queue in arrival
//                  order, up to the block's cap (the build deadline over
//                  the measured cost a transaction, as pr_select's cap;
//                  gas limits up to PR_GAS_OVER blocks' worth; the block's
//                  byte budget); it reads only the records' gas and length
//   xe_exec_run    execution: the seam where SCHED's kernel plugs in. v0:
//                  today's build-mode execution (node/import.tl
//                  imp_execute) of the block assembled from the kept raw
//                  bytes in ref order, each sender a hint from its record
//                  (nothing recovered or classified again when the record
//                  has it). A transaction the execution left out (failed)
//                  goes back to the queue's tail (dropped after XSV_TRIES),
//                  one the deadline or the block's gas cut to its head, and
//                  the block is executed again without the failed ones
//                  (as pr_end: a build that struck one is not sealed from
//                  that execution), at most XPP_ROUNDS times
//   xe_seal_block  seal: the transactions root over the kept raw bytes
//                  (xe/xe_seal.tl's ordered trie), the receipts root, bloom
//                  and gas from the execution, the header and block bytes
//                  written once from what the builder knows (no decode of
//                  the block it built), the digest the keccak of the
//                  header's bytes, then pr_seal's steps: the block kept as
//                  a verified candidate (vt_node_keep), its overlay sealed
//                  (ovl_seal), its receipts kept (vt_rx_save), its hashes
//                  kept for its finalization (mempool.tl mp_hx:
//                  xe_seal_keep), its parent record kept from the header
//                  (voter.tl vt_ad_built), so neither the next proposal on
//                  it nor its finalization (vt_parent_at) decodes it, and
//                  the state back at the tip by the tip's kept record
//                  (vt_rewind_lazy, no decode of the tip; the tables left
//                  at the block's overlay, which the next proposal on it
//                  and its finalization start from, so its records are
//                  not written back and again). A block executed
//                  with a failure left in it is verified as a peer's
//                  instead (pr_seal's slow path)
//   xe_fin_keep    the sealed block's refs kept, keyed by its digest, until
//                  xe_fin_poll (at the next proposal) finds it finalized
//                  (the finalized tip's chain of our blocks: refs freed,
//                  xe_src_fin) or dead (on no path to the new parent: refs
//                  back to the queue's head): O(block), nothing hashed
// Each proposal's stage times (us) are kept in xpp_l_* for the glue's XP
// line; in the P line node/val_glue.tl prints, cls_us is the v0 feed's,
// merge_us the selection's, lres_us the finalization poll's, root_us the
// execution's roots and seal_us the seal's (@budget lines below).

@deterministic;

const XPP_CAP = 8388608;             // block bytes: PR_CAP
const XPP_REFB = 131072;             // PR_MAXTX * 4: a block's refs
const XPP_ROUNDS = 4;                // executions a block, at most
const XFN_N = 64;                    // sealed blocks waiting for finalization
const XFN_RN = 524288;               // their refs' ring (4 * XSV_N refs)
const XFN_RB = 2097152;              // XFN_RN * 4
// The execution's ns a transaction (xpp_xns) is learned from blocks of
// XPP_EST_N or more besides node/propose.tl's rule (PR_EST_MIN or more, or
// a capped one that filled its cap), each sample at most XPP_XNS_MAX, and
// without TL_XE=3's one-time costs (xe_x3.tl x3_once_us): one slow block
// (an 11 s first execution filling the cache cold from disk3) set a cap of
// 87 transactions a block that no block under PR_EST_MIN could lower.
const XPP_EST_N = 32;
const XPP_XNS_MAX = 200000;

var xpp_ready_once: u64;
var xpp_buf: u64;                    // XPP_CAP bytes: the block
var xpp_p: u64;
var xpp_stk: [u64; 16];
var xpp_sp: u64;
var xpp_len: Len;                    // the last block's length
var xpp_hoff: u64;                   // its header item's offset and length
var xpp_hlen: u64;
var xpp_zero: [u8; 256];
var xpp_eroot: [u8; 32];             // keccak(0x80): the empty trie's root
var xpp_eomm: [u8; 32];              // keccak(0xc0): the empty ommers list's hash
var xpp_rh: [u8; 32];                // sha256(""): the empty requests hash
var xpp_rhx: [u8; 64] = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
var xpp_sr: [u8; 32];
var xpp_txr: [u8; 32];
var xpp_rr: [u8; 32];
var xpp_bl: [u8; 256];
var xpp_gas: Gas;
var xpp_refs: [u8; XPP_REFB];         // the block's refs (u32)
var xpp_n: u64;
var xpp_res: [u64; PR_MAXTX];        // per tx: status | 256 deferred | gas used << 32
var xpp_dirty: u64;                  // 1: the last execution left a failed tx in the block
var xpp_code: u64;                   // the last failure's import code
var xpp_xfail: u64;                  // 1: the last proposal failed in its execution
var xpp_t0: u64;                     // the proposal's start (us)
var xpp_xns: u64;                    // execution ns a tx (moving average)
var xpp_zns: u64;                    // seal ns a tx
var xpp_xs_max: u64;                 // the largest execution sample learned (ns a tx, before XPP_XNS_MAX)
var xpp_selcap: u64;
var xpp_bo: u64;                     // the first ref xpp_block assembles (TL_XE=3: the general segment's)
var xpp_par: [u8; 32];               // the proposal's parent (x3_hot)
var xpp_hgl: u64;                    // the header's gas limit and base fee (xpp_header)
var xpp_hbf: u64;

// the last proposal's figures (the glue's XP line)
var xpp_l_n: u64;
var xpp_l_sel: u64;
var xpp_l_exe: u64;
var xpp_l_seal: u64;
var xpp_l_fin: u64;
var xpp_l_feed: u64;
var xpp_l_fed: u64;
var xpp_l_hint: u64;
var xpp_l_rounds: u64;
var xpp_l_struck: u64;
var xpp_l_cut: u64;
var xpp_l_freed: u64;
var xpp_l_back: u64;
var xpp_l_full: u64;                 // 1: the selection stopped at a cap (count, gas or bytes), not an empty source
var xpp_l_stop: u64;                 // why it stopped: 0 an empty source, 1 the count cap, 2 gas, 3 bytes
var xpp_l_sn: u64;                   // its transactions, raw bytes (each + 4), byte budget and count cap
var xpp_l_sb: u64;
var xpp_l_budget: u64;
var xpp_l_scap: u64;
// totals
var xpp_n_prop: u64;
var xpp_n_struck: u64;
var xpp_n_cut: u64;
var xpp_n_slow: u64;
var xpp_n_xfail: u64;
var xpp_n_dead: u64;                 // refs back to the queue from blocks never finalized

// sealed blocks waiting for finalization
var xfn_on: [u64; XFN_N];
var xfn_dig: [u8; 2048];             // XFN_N * 32
var xfn_par: [u8; 2048];
var xfn_num: [u64; XFN_N];
var xfn_off: [Off; XFN_N];            // ring position of its first ref
var xfn_cnt: [u64; XFN_N];
var xfn_id: [u64; XFN_N];
var xfn_anc: [u64; XFN_N];
var xfn_refs: [u8; XFN_RB];
var xfn_rt: u64;                     // the ring's next position
var xfn_seq: u64;
var xpp_own: [u64; XSV_N];            // per ref: the id of the sealed block holding it (0 none)
var xpp_tmp: [u8; XPP_REFB];
var xpp_wd: [u8; 32];
var xpp_kw: [u8; 32];

// TL_XE_MULTI (read once; default on, TL_XE_MULTI=0 off): xe's pipeline on
// a validator of a network of several (the glue, xe_glue.tl, proposes
// through xg_propose whatever vd_n says; with TL_XE_MULTI=0 more validators
// keep the old path). A
// leader's block holds transactions the others' blocks may include first,
// so with it:
//   - xe_sel_take skips a ref whose transaction left the consensus
//     process's mempool (mempool.tl mp_include: a finalized block included
//     it, ours or a peer's; or the mempool dropped it): freed (xe_src_fin),
//     counted in stale=; and one an unfinalized ancestor of the parent
//     holds (node/pr_held.tl mh_held: a peer's block marks its entries as
//     it is verified, voter.tl vt_mempool_hints): back to the queue's head
//     after the selection, counted in held= (it is proposed again if that
//     ancestor is nullified). Records with no mempool entry (xe intake's
//     hot ones) are taken as before unless TL_XE_GOSSIP=1 sent them to
//     peers (then freed once a finalized block included them: xe_src.tl
//     xe_src_gone);
//   - each finalized block's digest (node/voter.tl, xe_fin_note) marks our
//     sealed block of that digest final, so xe_fin_poll frees it even when
//     the finalized tip is a peer's block above it (its walk from the tip
//     reaches only our consecutive blocks), counted in fnote=.
// A follower verifies a peer's block through node/voter.tl vt_node_verify
// (the generic import, every root checked; with TL_XE_VERIFY=1 its leading
// hot run on the kernel, xe_x3v.tl, after which the cache reflects that
// block), and TL_XE=3's cache is checked against each proposal's parent
// (xe_x3.tl x3_hot: dropped when it is not the block the cache reflects).
var xpp_kmulti: [u8; 16] = "TL_XE_MULTI=";
var xpp_multi: u64;                  // 0 unread, 1 off, 2 on
var xpp_n_fhx: u64;                  // finalizations whose hashes xe_fin_hx took from the records
var xpp_multi_x: u64;                // 1: TL_XE_MULTI=1 set (on whatever the validator count)
var xpp_nv: u64;                     // the validator count at the glue's last proposal (vd_n)
var xfn_fz: [u64; XFN_N];            // 1: finalized (xe_fin_note), freed at the next xe_fin_poll
var xpp_held: [u8; XPP_REFB];        // the selection's held refs (u32), back to the head after it
var xpp_one: [u8; 8];                // one ref (u32) for xe_src_fin
var xpp_l_gone: u64;                 // the last selection's stale and held refs
var xpp_l_held: u64;
var xpp_n_gone: u64;                 // totals
var xpp_n_held: u64;
var xpp_n_fnote: u64;


@once fn xpp_init() -> u64 {
    if xpp_ready_once == 1 {
        return 0;
    }
    xpp_ready_once = 1;
    xpp_buf = nd_mmap(XPP_CAP);
    let z = bufaddr(xpp_zero);
    store8(z, 0x80);
    keccak256(z, 1, bufaddr(xpp_eroot));
    store8(z, 0xc0);
    keccak256(z, 1, bufaddr(xpp_eomm));
    store8(z, 0);
    let i = 0;
    while i < 32 fuel 32 {
        xpp_rh[i] = (hex_val(xpp_rhx[2 * i]) * 16 + hex_val(xpp_rhx[2 * i + 1])) & 255;
        i = i + 1;
    }
    return 0;
}

// ---- the block's bytes (pr_block's layout) ----

fn xpp_b(v: u64) -> u64 {
    let p = xpp_p;
    if xpp_buf == 0 || p >= XPP_CAP {
        rt_fatal(70);
        return 0;
    }
    store8(xpp_buf + p, v & 255);
    xpp_p = p + 1;
    return 0;
}

// n bytes from src (the caller's span).
@span(src, n) fn xpp_put(src: u64, n: u64) -> u64 {
    let p = xpp_p;
    if xpp_buf == 0 || p > XPP_CAP || n > XPP_CAP - p {
        rt_fatal(70);
        return 0;
    }
    mem_copy(xpp_buf + p, src, n);
    xpp_p = p + n;
    return 0;
}

// Bytes an RLP length header of n takes.
@total fn xpp_hlen_of(n: u64) -> u64 {
    if n < 56 {
        return 1;
    }
    let k = 1;
    let t = n >> 8;
    while t > 0 && k < 8 fuel 8 {
        k = k + 1;
        t = t >> 8;
    }
    return 1 + k;
}

fn xpp_hdr(base: u64, n: u64) -> u64 {
    if n < 56 {
        return xpp_b(base + n);
    }
    let k = xpp_hlen_of(n) - 1;
    xpp_b(base + 55 + k);
    while k > 0 fuel 8 {
        k = k - 1;
        xpp_b((n >> (8 * k)) & 255);
    }
    return 0;
}

@span(p, n) fn xpp_str(p: u64, n: u64) -> u64 {
    if n == 1 && load8(p) < 0x80 {
        return xpp_b(load8(p));
    }
    xpp_hdr(0x80, n);
    return xpp_put(p, n);
}

fn xpp_u64(v: u64) -> u64 {
    if v == 0 {
        return xpp_b(0x80);
    }
    if v < 0x80 {
        return xpp_b(v);
    }
    let k = xpp_hlen_of(v) - 1;
    if v < 56 {
        k = 1;
    }
    xpp_b(0x80 + k);
    while k > 0 fuel 8 {
        k = k - 1;
        xpp_b((v >> (8 * k)) & 255);
    }
    return 0;
}

fn xpp_open() -> u64 {
    let sp = xpp_sp;
    if sp >= 16 {
        rt_fatal(70);
        return 0;
    }
    xpp_stk[sp] = xpp_p;
    xpp_sp = sp + 1;
    xpp_p = wadd(xpp_p, 9);
    return 0;
}

fn xpp_close() -> u64 {
    let sp = xpp_sp;
    if sp == 0 || sp > 16 {
        rt_fatal(70);
        return 0;
    }
    xpp_sp = sp - 1;
    let s = xpp_stk[sp - 1];
    let e = xpp_p;
    if xpp_buf == 0 || s > XPP_CAP - 9 || e < s + 9 || e > XPP_CAP {
        rt_fatal(70);
        return 0;
    }
    let pay = wsub(wsub(e, s), 9);
    xpp_p = s;
    xpp_hdr(0xc0, pay);
    let h = wsub(xpp_p, s);
    // h <= 9: a copy to a lower address (mem_copy's forward words)
    mem_copy(wadd(xpp_buf, wadd(s, h)), wadd(xpp_buf, wadd(s, 9)), pay);
    xpp_p = wadd(wadd(s, h), pay);
    return 0;
}

// The TempoHeader item at xpp_p (node/propose.tl pr_block's).
@after(pr_fee_own) @span(sr, 32, txr, 32, rr, 32, bl, 256) fn xpp_header(ts_ms: Millis, view: View, sr: u64, txr: u64, rr: u64, bl: u64, gas: Gas) -> u64 {
    let ts: u64 = ts_ms / 1000;
    let gl = imp_p_gas_limit;
    let f = imp_hf_at(ts);
    let shared = gl / 10;
    if hf_at(f, Hardfork.T4) {
        shared = 0;
    }
    let general = imp_general_gas(f, gl, shared);
    xpp_open();                      // TempoHeader
    xpp_u64(general);
    xpp_u64(shared);
    xpp_u64(ts_ms % 1000);
    xpp_open();                      // inner
    xpp_str(imp_p_hash_m(), 32);
    xpp_str(bufaddr(xpp_eomm), 32);
    xpp_put20(vt_fee_recipient);
    xpp_str(sr, 32);
    xpp_str(txr, 32);                // transactions root
    xpp_str(rr, 32);                 // receipts root
    xpp_str(bl, 256);                // logs bloom
    xpp_u64(0);                      // difficulty
    xpp_u64(wadd(imp_p_number, 1));
    xpp_u64(gl);
    xpp_u64(gas);                    // gas used
    xpp_u64(ts);
    xpp_extra();                     // extra data
    xpp_str(bufaddr(xpp_zero), 32);   // mix hash
    xpp_str(bufaddr(xpp_zero), 8);    // nonce
    let bf = imp_next_base_fee(ts);
    xpp_hgl = gl;
    xpp_hbf = bf;
    xpp_u64(bf);
    xpp_str(bufaddr(xpp_eroot), 32);  // withdrawals root
    xpp_u64(0);                      // blob gas used
    xpp_u64(0);                      // excess blob gas
    xpp_str(bufaddr(xpp_zero), 32);   // parent beacon block root
    xpp_str(bufaddr(xpp_rh), 32);     // requests hash
    xpp_close();
    // consensus context; from T14 none without a proposer key (node/propose.tl pr_block_w)
    if hf_before(f, Hardfork.T14) || hd_iszero(bufaddr(vt_ctx_leader), 32) == 0 {
        xpp_open();
        xpp_u64(vt_ctx_epoch);
        xpp_u64(view);
        xpp_u64(vt_ctx_pview);
        xpp_str(bufaddr(vt_ctx_leader), 32);
        xpp_close();
    }
    xpp_close();
    return 0;
}

// The fee recipient (vt_fee_recipient: 20 bytes, node/propose.tl
// pr_init's or a driver's; 0 is the zero address) as a 20-byte string.
fn xpp_put20(a: u64) -> u64 {
    xpp_hdr(0x80, 20);
    let p = xpp_p;
    if xpp_buf == 0 || p > XPP_CAP - 20 {
        rt_fatal(70);
        return 0;
    }
    if a == 0 {
        mem_copy(xpp_buf + p, bufaddr(xpp_zero), 20);
    } else {
        mem_copy(xpp_buf + p, a, 20);
    }
    xpp_p = p + 20;
    return 0;
}

// The extra data (vt_extra, vt_extra_n bytes: the glue's outcome or dealer
// log, a driver's buffer) as a string.
var xpp_x1: [u8; 8];
fn xpp_extra() -> u64 {
    let n = vt_extra_n;
    if n == 0 {
        return xpp_b(0x80);
    }
    if n == 1 {
        mem_copy(bufaddr(xpp_x1), vt_extra, 1);
        return xpp_str(bufaddr(xpp_x1), 1);
    }
    xpp_hdr(0x80, n);
    let p = xpp_p;
    if xpp_buf == 0 || p > XPP_CAP || n > XPP_CAP - p {
        rt_fatal(70);
        return 0;
    }
    mem_copy(xpp_buf + p, vt_extra, n);
    xpp_p = p + n;
    return 0;
}

// Ref r's block item: its raw bytes as a typed tx's string, or a legacy
// one's list as it is. Its length.
@insns(220) fn xpp_item_len(r: u64) -> Len {
    let x = xe_src_rec(r);
    let n = xr_raw_len(x);
    if n == 0 || n > XSV_RAWC {
        rt_fatal(70);
        return 0;
    }
    let raw = xe_src_raw(r, n);
    if load8(raw) >= 0xc0 || (n == 1 && load8(raw) < 0x80) {
        return n;
    }
    return xpp_hlen_of(n) + n;
}

@insns(9800) fn xpp_item(r: u64) -> u64 {
    let x = xe_src_rec(r);
    let n = xr_raw_len(x);
    if n == 0 || n > XSV_RAWC {
        rt_fatal(70);
        return 0;
    }
    let raw = xe_src_raw(r, n);
    if load8(raw) >= 0xc0 {
        return xpp_put(raw, n);
    }
    return xpp_str(raw, n);
}

// The block of the n refs in xpp_refs on the current parent record (the
// state at the parent: node/propose.tl pr_at_parent), with these roots,
// bloom and gas used, into xpp_buf: its length (xpp_len), the header item at
// xpp_hoff (xpp_hlen bytes).
@after(pr_fee_own) @span(sr, 32, txr, 32, rr, 32, bl, 256) fn xpp_block(ts_ms: Millis, view: View, sr: u64, txr: u64, rr: u64, bl: u64, gas: Gas) -> u64 {
    let n = xpp_n;
    if n > PR_MAXTX {
        rt_fatal(70);
        return 0;
    }
    xpp_sp = 0;
    xpp_p = 9;
    xpp_header(ts_ms, view, sr, txr, rr, bl, gas);
    let hl = wsub(xpp_p, 9);
    let t = 0;
    let k = xpp_bo;
    while k < n fuel PR_MAXTX {
        t = wadd(t, xpp_item_len(xe_ld32(bufaddr(xpp_refs) + k * 4)));
        k = k + 1;
    }
    let pay = wadd(wadd(hl, xpp_hlen_of(t)), wadd(t, 2));
    let bh = xpp_hlen_of(pay);
    if xpp_buf == 0 || hl > XPP_CAP - 9 || pay > XPP_CAP - 9 {
        rt_fatal(70);
        return 0;
    }
    // the header item down to its place after the block's list header
    // (bh <= 9: a forward copy)
    mem_copy(xpp_buf + bh, xpp_buf + 9, hl);
    xpp_p = 0;
    xpp_hdr(0xc0, pay);
    xpp_hoff = bh;
    xpp_hlen = hl;
    xpp_p = bh + hl;
    xpp_hdr(0xc0, t);
    k = xpp_bo;
    while k < n fuel PR_MAXTX {
        xpp_item(xe_ld32(bufaddr(xpp_refs) + k * 4));
        k = k + 1;
    }
    xpp_b(0xc0);                     // ommers
    xpp_b(0xc0);                     // withdrawals
    xpp_len = xpp_p;
    return xpp_p;
}

// ---- the session ----

session XeBlock {
    -> XeSelected by xe_sel_take;
    XeSelected -> XeExecuted by xe_exec_run;
    XeExecuted -> XeSealed by xe_seal_block;
    XeSealed -> by xe_fin_keep;
}

// 1 on a validator of several (xpp_nv, the glue's) unless TL_XE_MULTI=0,
// and with TL_XE_MULTI=1 whatever the count; else 0, so a lone validator's
// pipeline is the one it had before the default (no stale=, held= or fnote=
// bookkeeping) unless TL_XE_MULTI=1 asks for it.
fn xpp_multi_on() -> u64 {
    if xpp_multi == 0 {
        xpp_multi = 1;
        if imp_env(bufaddr(xpp_kmulti), 12, 1) != 0 {
            xpp_multi = 2;
        }
        if imp_env(bufaddr(xpp_kmulti), 12, 0) != 0 {
            xpp_multi_x = 1;
        }
    }
    if xpp_multi == 2 && (xpp_nv > 1 || xpp_multi_x == 1) {
        return 1;
    }
    return 0;
}

// node/voter.tl: the block with digest d32 finalized (on the committed
// chain, whoever proposed it). With TL_XE_MULTI=1 our sealed block of that
// digest is marked final, its refs freed at the next xe_fin_poll.
@span(d32, 32) fn xe_fin_note(d32: u64) -> u64 {
    if xpp_multi_on() == 0 {
        return 0;
    }
    let i = xfn_find(d32);
    if i < XFN_N {
        xfn_fz[i] = 1;
        xpp_n_fnote = wadd(xpp_n_fnote, 1);
    }
    return 0;
}

// Selection: refs popped from the ready queue into xpp_refs (xpp_n), up to
// the cap. Never fails (an empty block is a block).
@budget(stage=xe_select, us_tx=0.3, ratchet=5.0, field=P.merge_us, per=P.t)
fn xe_sel_take(ts_ms: Millis, view: View) -> XeSelected {
    let t0 = imp_now_us();
    let cap = PR_MAXTX;
    xpp_selcap = 0;
    if vt_build_ms > 0 && xpp_xns > 0 {
        let el = wsub(imp_now_ms(), pr_t0);
        let left = 0;
        if vt_build_ms > el {
            left = vt_build_ms - el;
        }
        let d = wadd(xpp_xns, xpp_zns);
        if d == 0 {
            d = 1;
        }
        let c = wadd(wmul(wmul(left, 1000000) / d, 9) / 8, 64);
        if c < cap {
            cap = c;
            xpp_selcap = c;
        }
    } else if vt_build_ms > 0 && PR_COLD < cap {
        cap = PR_COLD;
        xpp_selcap = PR_COLD;
    }
    // no more than the execution runs (vt_build_maxtx: drivers' cap)
    if vt_build_maxtx > 0 && vt_build_maxtx < cap {
        cap = vt_build_maxtx;
    }
    let glim = wmul(imp_p_gas_limit, PR_GAS_OVER);
    let budget = wsub(PR_CAP - 65536, vt_extra_n);
    let sum = 0;
    let bytes = 0;
    let n = 0;
    let multi = xpp_multi_on();
    let nh = 0;
    let c = 0;
    xpp_l_gone = 0;
    if multi == 1 {
        pr_bid = wadd(pr_bid, 1);    // mh_held walks the parent's unfinalized chain once for this selection
    }
    xpp_l_full = 1;
    xpp_l_stop = 1;
    while n < cap && n < PR_MAXTX && c < XSV_N fuel XSV_N {
        c = c + 1;
        if wadd(sum, 21000) > glim {
            xpp_l_stop = 2;
            break;
        }
        if wadd(bytes, 128) > budget {
            xpp_l_stop = 3;
            break;
        }
        if xe_src_pop(1, bufaddr(xpp_refs) + n * 4) == 0 {
            xpp_l_full = 0;
            xpp_l_stop = 0;
            break;
        }
        let r = xe_ld32(bufaddr(xpp_refs) + n * 4);
        if multi == 1 {
            let g = xe_src_gone(r);
            if g == 1 {
                xe_st32(bufaddr(xpp_one), r);
                xe_src_fin(bufaddr(xpp_one), 1);
                xpp_l_gone = wadd(xpp_l_gone, 1);
                continue;
            }
            if g == 2 && nh < PR_MAXTX {
                xe_st32(mem_sl(bufaddr(xpp_held), XPP_REFB, wmul(nh, 4), 4), r);
                nh = nh + 1;
                continue;
            }
        }
        let x = xe_src_rec(r);
        sum = wadd(sum, load64(x + XR_GAS));
        bytes = wadd(bytes, wadd(xr_raw_len(x), 4));
        n = n + 1;
    }
    // the held ones back to the queue's head, in their order
    let k = nh;
    while k > 0 fuel PR_MAXTX {
        k = k - 1;
        xe_src_requeue(xe_ld32(mem_sl(bufaddr(xpp_held), XPP_REFB, wmul(k, 4), 4)));
    }
    xpp_l_held = nh;
    xpp_l_sn = n;
    xpp_l_sb = bytes;
    xpp_l_budget = budget;
    xpp_l_scap = cap;
    if xpp_l_scap > PR_MAXTX {
        xpp_l_scap = PR_MAXTX;
    }
    xpp_n_gone = wadd(xpp_n_gone, xpp_l_gone);
    xpp_n_held = wadd(xpp_n_held, nh);
    xpp_n = n;
    xpp_l_sel = wsub(imp_now_us(), t0);
    return 1;
}

// Ref i of the selection (xpp_refs; halts past it).
@insns(55) fn xpp_ref(i: u64) -> u64 {
    return xe_ld32(mem_sl(bufaddr(xpp_refs), XPP_REFB, wmul(i, 4), 4));
}

// Every ref of the block being built back to the queue's head, in order.
fn xpp_back_all() -> u64 {
    let n = xpp_n;
    if n > PR_MAXTX {
        n = PR_MAXTX;
    }
    while n > 0 fuel PR_MAXTX {
        n = n - 1;
        xe_src_requeue(xe_ld32(bufaddr(xpp_refs) + n * 4));
    }
    xpp_n = 0;
    return 0;
}

// The senders the records hold as import.tl sender hints, for the refs
// from b on (the block xpp_block assembled).
fn xpp_hints(b: u64) -> u64 {
    let n = wsub(xpp_n, b);
    if n > PR_MAXTX || b > PR_MAXTX {
        rt_fatal(70);
        return 0;
    }
    let hb = imp_hint_m();
    let h = 0;
    let k = 0;
    while k < n && k < IMP_MAX_TX && wadd(b, k) < PR_MAXTX fuel PR_MAXTX {
        let x = xe_src_rec(xpp_ref(wadd(b, k)));
        if (xr_flags(x) & XR_F_SENDER) != 0 {
            store8(hb + k * 21, 0);
            mem_copy(hb + k * 21 + 1, x + XR_SENDER, 20);
            h = wadd(h, 1);
        } else {
            store8(hb + k * 21, 1);
        }
        k = k + 1;
    }
    imp_hint_n = n;
    return h;
}

// One build-mode execution of the block of xpp_refs on the state at the
// parent: 0, else its import code. Leaves the failed and cut refs out of
// xpp_refs (the failed retried at the queue's tail, the cut back at its
// head) and each kept tx's result in xpp_res; xpp_l_struck counts the
// failed ones. With TL_XE=3 the first x3_base() refs are the hot segment
// the kernel ran (src-tl/xe/xe_x3.tl x3_hot): the block executed here is
// the rest (the general segment), the import writing the hot segment and
// putting its receipts first (xe_hot_put).
@after(pr_fee_own) @grant(decode) fn xpp_exec_once(ts_ms: Millis, view: View, first: u64) -> u64 {
    let b = x3_base();
    if b > xpp_n {
        return ImpErr.UnavCap;
    }
    xpp_bo = b;
    let len = xpp_block(ts_ms, view, bufaddr(xpp_zero), bufaddr(xpp_eroot), bufaddr(xpp_eroot), bufaddr(xpp_zero), 0);
    xpp_bo = 0;
    let e = vt_decode(xpp_buf, len);
    if e != 0 {
        return e;
    }
    xpp_l_hint = xpp_hints(b);
    let n = wsub(xpp_n, b);
    imp_build = 1;
    imp_b_skip = 1;
    imp_b_deadline = 0;
    if first == 1 && vt_build_ms > 0 {
        // leave the measured time sealing takes (at most a third)
        let z = wmul(n, xpp_zns) / 1000000;
        if z > vt_build_ms / 3 {
            z = vt_build_ms / 3;
        }
        // (and TL_XE=3's one-time costs already spent: x3_once_us)
        imp_b_deadline = wsub(wadd(wadd(pr_t0, vt_build_ms), x3_once_us() / 1000), z);
    }
    imp_b_maxtx = vt_build_maxtx;
    imp_b_root_us = 0;
    // (not handed to TL_WARM_BUILD's persistent workers: their records
    // follow the old path's build, and with them a Hand run executed 1.85
    // ms/tx against 0.09 without)
    // SCHED's switch point: with TL_XE=3 the kernel ran the leading hot
    // segment already (x3_hot, before the rounds); the import writes it
    // and executes the rest (the general tier).
    x3_arm_on();
    let tx0 = imp_now_us();
    e = imp_execute(0);
    x3_arm_off(wsub(imp_now_us(), tx0));
    pr_stg[PR_G_ROOT] = wadd(pr_stg[PR_G_ROOT], imp_b_root_us);
    imp_build = 0;
    imp_b_skip = 0;
    imp_b_deadline = 0;
    imp_b_maxtx = 0;
    if e != 0 {
        return e;
    }
    if n > PR_MAXTX || n > IMP_MAX_TX || xpp_n > PR_MAXTX {
        return ImpErr.UnavCap;
    }
    let sk = imp_skip_m();
    let cut = imp_b_cut;
    if cut > n {
        cut = n;
    }
    // the cut ones (all skipped) back to the head, last first
    let k = n;
    while k > cut fuel PR_MAXTX {
        k = k - 1;
        if wadd(b, k) < PR_MAXTX {
            xe_src_requeue(xpp_ref(wadd(b, k)));
        }
        xpp_l_cut = wadd(xpp_l_cut, 1);
    }
    let kept = 0;
    if imp_keep == 1 && imp_kept != 0 {
        kept = 1;
    }
    let j = b;
    k = 0;
    while k < cut && j <= wadd(b, k) && wadd(b, k) < PR_MAXTX fuel PR_MAXTX {
        let r = xpp_ref(wadd(b, k));
        if load8(sk + k) == 1 {
            xe_src_retry(r);
            xpp_l_struck = wadd(xpp_l_struck, 1);
        } else {
            if j < PR_MAXTX {
                xe_st32(mem_sl(bufaddr(xpp_refs), XPP_REFB, wmul(j, 4), 4), r);
                xpp_res[j] = xpp_result(kept, wadd(b, k));
            }
            j = wadd(j, 1);
        }
        k = k + 1;
    }
    xpp_n = j;
    return 0;
}

// Kept receipt k's status and gas used as a result word (1 when the RPC
// keeps no receipts: kept 0).
@insns(570) fn xpp_result(kept: u64, k: u64) -> u64 {
    if kept == 0 || k >= IMP_MAX_TX {
        return 1;
    }
    // imp_kept: 32 bytes a tx (node/import.tl imp_keep_tx), IMP_MAX_TX of them
    mem_copy(bufaddr(xpp_kw), wadd(imp_kept, k * 32), 32);
    return (load64(bufaddr(xpp_kw)) & 255) | ((load64(bufaddr(xpp_kw) + 16) & 4294967295) << 32);
}

// The general segment's footprints (refs b .. xpp_n of the selection: the
// block's refs past TL_XE=3's hot segment, every ref without it) interned
// into xe's key table before it runs (src-tl/xe/xe_fp.tl), then the new
// keys' hashed keys written in one batch (xk_hseal); without the key
// table here (no xe intake, TL_XE_SRC=0, or the offline builder: nobody
// ran xs_open), each counts as xfp_skip. xe_fin_keep frees the kids at the
// seal and xe_fin_poll reclaims them at finalization.
fn xpp_fp(b: u64) -> u64 {
    xfp_begin();
    let n = xpp_n;
    if b >= n || n > PR_MAXTX {
        return 0;
    }
    if xfp_on() == 0 {
        return xfp_skip(n - b);
    }
    let o = xs_own(XFP_SITE);
    let k = b;
    while k < n && k < PR_MAXTX fuel PR_MAXTX {
        xfp_intern(o, xe_src_rec(xpp_ref(k)));
        k = k + 1;
    }
    // the new kids' hashed keys, 8 at a time (xe_st.tl xk_hseal)
    xk_hseal(o);
    return 0;
}

// Execution: the block executed until no failed tx is left in it (at most
// XPP_ROUNDS times; each time again on the state at the parent, nanc
// unfinalized ancestors under it). 0 when it failed whole (xpp_code; its
// refs back to the queue's head).
@after(pr_fee_own) @grant(decode) fn xe_exec_run(b: XeSelected, ts_ms: Millis, view: View, nanc: u64) -> XeExecuted {
    let t0 = imp_now_us();
    xpp_dirty = 0;
    xpp_l_struck = 0;
    xpp_l_cut = 0;
    x3_hot(bufaddr(xpp_par), ts_ms);   // TL_XE=3: the hot segment on the kernel (xe_x3.tl)
    xpp_fp(x3_base());                 // the general segment's footprints (xe_fp.tl)
    let rounds = 0;
    let e = 0;
    while rounds < XPP_ROUNDS fuel XPP_ROUNDS {
        if rounds > 0 {
            e = vt_at(nanc, 0, 0);
            if e != 0 {
                break;
            }
        }
        let s0 = xpp_l_struck;
        let first = 0;
        if rounds == 0 {
            first = 1;
        }
        e = xpp_exec_once(ts_ms, view, first);
        rounds = rounds + 1;
        if e != 0 || xpp_l_struck == s0 {
            break;
        }
        xpp_dirty = 1;
        if rounds < XPP_ROUNDS {
            xpp_dirty = 0;
        }
    }
    xpp_l_rounds = rounds;
    if e != 0 {
        x3_after(0);
        xpp_l_exe = wsub(imp_now_us(), t0);
        x3_done(xpp_l_exe);
        xpp_code = e;
        xpp_back_all();
        return 0;
    }
    x3_after(1);                     // TL_XE=3: the cache follows the general segment's writes
    xpp_l_exe = wsub(imp_now_us(), t0);
    x3_done(xpp_l_exe);
    return 1;
}

// The transactions root of xpp_refs over their kept raw bytes into xpp_txr
// (node/propose.tl pr_root's trie, built as xe/xe_seal.tl's ordered trie:
// xsl_root, bottom-up with keccak256_many): 0, else ImpErr.UnavTrie.
fn xpp_txroot() -> u64 {
    let n = xpp_n;
    if n == 0 {
        mem_copy(bufaddr(xpp_txr), bufaddr(xpp_eroot), 32);
        return 0;
    }
    if n > PR_MAXTX {
        rt_fatal(70);
        return 0;
    }
    if xsl_ready == 0 {
        xsl_init(bufaddr(xpp_zero));     // the fee token only feeds xsl_block's receipts
    }
    let k = 0;
    while k < n fuel PR_MAXTX {
        let r = xe_ld32(bufaddr(xpp_refs) + k * 4);
        let len = xr_raw_len(xe_src_rec(r));
        xsl_val(k, xe_src_raw(r, len), len);
        k = k + 1;
    }
    if xsl_root(n, bufaddr(xpp_txr)) != 0 {
        return ImpErr.UnavTrie;
    }
    return 0;
}

// node/import.tl's build, its receipts root: the open trie (store/
// trie_iface.tl's, from trie_begin: the receipts, keys 0..n-1 in order) by
// xe_seal.tl's ordered trie (xsl_mpt_root: bottom-up, keccak256_many
// batches, no sort) rather than mpt_root, then closed as trie_root closes
// it (its mark popped, mpt.tl's arena truncated to it): 1. 0 with the trie
// open and nothing changed when it does not apply (one entry, or keys not
// from 0, as TL_XE=4's general receipts): the caller's trie_root roots it.
@span(out, 32) fn xe_rroot(out: u64) -> u64 {
    if sti_depth == 0 {
        return 0;
    }
    if xsl_ready == 0 {
        xsl_init(bufaddr(xpp_zero));     // the fee token only feeds xsl_block's receipts
    }
    let m = sti_marks[sti_depth - 1];
    if xsl_mpt_root(m, out) == 0 || sti_depth == 0 {
        return 0;
    }
    sti_depth = sti_depth - 1;
    mpt_truncate(m);
    return 1;
}

// The block's hashes kept for its finalization (node/pr_hx.tl pr_hx_seal's,
// from the records: TL_FIN_HX as there).
@span(d32, 32) fn xe_seal_keep(d32: u64) -> u64 {
    let mode = imp_env(bufaddr(pr_hx_k), 10, 1);
    let n = xpp_n;
    if mode == 0 || imp_b_defer == 1 || mp_on == 0 || mp_h == 0 || n > PR_MAXTX || n > MP_HXN {
        return 0;
    }
    mp_hx_ok = 0;
    let k = 0;
    while k < n && k < MP_HXN fuel PR_MAXTX {
        let x = xe_src_rec(xe_ld32(bufaddr(xpp_refs) + k * 4));
        mem_copy(mp_hxp(k), x + XR_HASH, 32);
        k = k + 1;
    }
    if mode == 2 && n > 1 {
        mem_copy(mp_hxp(1), mp_hxp(0), 32);
    }
    mp_hx_n = n;
    mem_copy(bufaddr(mp_hx_d), d32, 32);
    mp_hx_ok = 1;
    vt_n_hxkeep = wadd(vt_n_hxkeep, 1);
    return 0;
}

// node/voter.tl vt_fin_ovl, when the pool's kept hashes are another
// block's (the next block's seal, xe_seal_keep, replaced them before this
// one finalized): our sealed block with digest d32 gets them back from its
// records (xe_fin_keep's refs, which stay ours until xe_fin_poll frees
// them), each its XR_HASH, the hash the front worker took of the bytes the
// block holds (xe_fe.tl), as xe_seal_keep took them; 1 when kept, else 0
// (not ours, no longer kept, or not kept by TL_FIN_HX).
@span(d32, 32) fn xe_fin_hx(d32: u64) -> u64 {
    let i = xfn_find(d32);
    if i >= XFN_N || xfn_on[i] == 0 {
        return 0;
    }
    let mode = imp_env(bufaddr(pr_hx_k), 10, 1);
    let n = xfn_cnt[i];
    if mode == 0 || mp_on == 0 || mp_h == 0 || n > PR_MAXTX || n > MP_HXN {
        return 0;
    }
    mp_hx_ok = 0;
    let o = xfn_off[i];
    let k = 0;
    while k < n && k < MP_HXN fuel PR_MAXTX {
        let r = xe_ld32(bufaddr(xfn_refs) + (wadd(o, k) % XFN_RN) * 4);
        let x = xe_src_rec(r);
        mem_copy(mp_hxp(k), x + XR_HASH, 32);
        k = k + 1;
    }
    if mode == 2 && n > 1 {
        mem_copy(mp_hxp(1), mp_hxp(0), 32);
    }
    mp_hx_n = n;
    mem_copy(bufaddr(mp_hx_d), d32, 32);
    mp_hx_ok = 1;
    xpp_n_fhx = wadd(xpp_n_fhx, 1);
    return 1;
}

// Seal: 1 with the digest at out, the block kept as a verified candidate
// on parent; else 0 (vt_propose_code).
@budget(stage=xe_seal, us_tx=1.5, ratchet=20, field=P.seal_us, per=P.t)
@run @after(pr_fee_own) @grant(decode) @span(parent, 32, out, 32) fn xe_seal_block(b: XeExecuted, parent: u64, ts_ms: Millis, view: View, out: u64) -> XeSealed {
    let t0 = imp_now_us();
    mem_copy(bufaddr(xpp_sr), imp_root_m(), 32);
    mem_copy(bufaddr(xpp_rr), imp_b_rroot_m(), 32);
    mem_copy(bufaddr(xpp_bl), imp_bloom_m(), 256);
    xpp_gas = imp_b_gas;
    let reached = imp_exec_reached;
    let num = wadd(imp_p_number, 1);
    let te = xpp_txroot();
    if te != 0 {
        vt_rewind();
        vt_propose_code = te;
        xpp_l_seal = wsub(imp_now_us(), t0);
        return 0;
    }
    let len = xpp_block(ts_ms, view, bufaddr(xpp_sr), bufaddr(xpp_txr), bufaddr(xpp_rr), bufaddr(xpp_bl), xpp_gas);
    if xpp_buf == 0 || xpp_hoff > XPP_CAP || xpp_hlen > XPP_CAP - xpp_hoff {
        rt_fatal(70);
        return 0;
    }
    keccak256(xpp_buf + xpp_hoff, xpp_hlen, out);
    if xpp_dirty == 0 && vt_self_check == 0 {
        xe_seal_keep(out);
        vt_node_keep(out, xpp_buf, len, num, ts_ms, parent);
        let s = vt_find(out);
        if s < VT_N && mem_eq(bufaddr(vt_par) + s * 32, parent, 32) == 1 {
            if vt_st[s] != VtSt.Valid && ovl_on() == 1 {
                ovl_seal(out);
            }
            // its receipts are the execution's, whose roots it seals
            if reached == 2 && imp_b_defer == 0 {
                vt_rx_save(out, 3);
            }
            // our own block, valid without a second execution: its roots
            // are this execution's, as on the old path (node/propose.tl
            // pr_seal; vt_self_check=1 verifies it as a peer's) and in
            // Rust tempo, whose consensus records its own proposal as
            // verified without calling verify and whose build returns the
            // payload builder's executed block with no new_payload of it;
            // the other validators verify it
            vt_mark_ok(s);
            vt_code[s] = 0;
            vt_n_self = wadd(vt_n_self, 1);
            mem_copy(bufaddr(imp_hash), out, 32);
            // its parent record from the header written above, so the
            // next proposal on it and its finalization (vt_parent_at)
            // decode nothing; the tip's from its last advance (no decode)
            vt_ad_built(out, bufaddr(xpp_sr), num, ts_ms, xpp_hgl, xpp_gas, xpp_hbf);
            vt_rewind_lazy();
            pr_stg[PR_G_SEAL] = wsub(imp_now_us(), t0);
            xpp_l_seal = pr_stg[PR_G_SEAL];
            return 1;
        }
    }
    // verified as a peer's (pr_seal's slow path)
    xpp_n_slow = wadd(xpp_n_slow, 1);
    vt_rewind();
    let de = vt_decode(xpp_buf, len);
    if de != 0 {
        vt_propose_code = de;
        xpp_l_seal = wsub(imp_now_us(), t0);
        return 0;
    }
    if mem_eq(bufaddr(imp_hash), out, 32) == 0 {
        vt_propose_code = PrNoBlock.Invalid;
        xpp_l_seal = wsub(imp_now_us(), t0);
        return 0;
    }
    vt_node_block(out, xpp_buf, len);
    let save = vt_ctx_on;
    vt_ctx_on = 0;
    let v = vt_node_verify(parent, out);
    vt_ctx_on = save;
    pr_stg[PR_G_SEAL] = wsub(imp_now_us(), t0);
    xpp_l_seal = pr_stg[PR_G_SEAL];
    if v != 1 {
        vt_propose_code = vt_last_code;
        return 0;
    }
    return 1;
}

// ---- finalization ----

// The live entry holding digest d32, else XFN_N.
@span(d32, 32) fn xfn_find(d32: u64) -> u64 {
    let i = 0;
    while i < XFN_N fuel XFN_N {
        if xfn_on[i] == 1 && mem_eq(bufaddr(xfn_dig) + i * 32, d32, 32) == 1 {
            return i;
        }
        i = i + 1;
    }
    return XFN_N;
}

// Entry i's refs still held by it (xpp_own), into xpp_tmp: their count.
fn xfn_take(i: u64) -> u64 {
    if i >= XFN_N {
        return 0;
    }
    let id = xfn_id[i];
    let n = xfn_cnt[i];
    if n > PR_MAXTX {
        n = PR_MAXTX;
    }
    let m = 0;
    let k = 0;
    while k < n fuel PR_MAXTX {
        let r = xe_ld32(bufaddr(xfn_refs) + (wadd(xfn_off[i], k) % XFN_RN) * 4);
        if r < XSV_N && xpp_own[r] == id {
            xpp_own[r] = 0;
            if m < PR_MAXTX {
                xe_st32(bufaddr(xpp_tmp) + m * 4, r);
                m = m + 1;
            }
        }
        k = k + 1;
    }
    xfn_on[i] = 0;
    xfn_fz[i] = 0;
    return m;
}

// Entry i finalized: its refs freed.
fn xfn_fin(i: u64) -> u64 {
    let m = xfn_take(i);
    if m > PR_MAXTX {
        return 0;
    }
    xe_src_fin(bufaddr(xpp_tmp), m);
    xpp_l_freed = wadd(xpp_l_freed, m);
    return m;
}

// Entry i dead (never finalized): its refs back to the queue's head, in
// their order.
fn xfn_back(i: u64) -> u64 {
    let m = xfn_take(i);
    if m > PR_MAXTX {
        return 0;
    }
    let k = m;
    while k > 0 fuel PR_MAXTX {
        k = k - 1;
        xe_src_requeue(xe_ld32(bufaddr(xpp_tmp) + k * 4));
    }
    xpp_l_back = wadd(xpp_l_back, m);
    xpp_n_dead = wadd(xpp_n_dead, m);
    return m;
}

// Before a proposal on parent: our sealed blocks on the finalized tip's
// chain freed, those on no path to parent (a nullified view's, or below
// the tip on another branch) back to the queue. O(their transactions).
@budget(stage=xe_finalize, us_tx=0.2, ratchet=5.0, field=P.lres_us, per=P.t)
@run @span(parent, 32) fn xe_fin_poll(parent: u64) -> u64 {
    let t0 = imp_now_us();
    xpp_l_freed = 0;
    xpp_l_back = 0;
    let hi = 0;
    if vt_have_tip == 1 {
        let i = xfn_find(bufaddr(vt_tip));
        let g = 0;
        while i < XFN_N && g < XFN_N fuel XFN_N {
            let p = bufaddr(xfn_par) + i * 32;
            if xfn_num[i] > hi {
                hi = xfn_num[i];
            }
            xfn_fin(i);
            i = xfn_find(p);
            g = g + 1;
        }
    }
    if xpp_multi_on() == 1 {
        // our blocks a finalization named (xe_fin_note), wherever the tip is
        let f = 0;
        while f < XFN_N fuel XFN_N {
            if xfn_on[f] == 1 && xfn_fz[f] == 1 {
                if xfn_num[f] > hi {
                    hi = xfn_num[f];
                }
                xfn_fin(f);
            }
            f = f + 1;
        }
    }
    if xfp_on() == 1 {
        // the footprints' kids freed in blocks up to the highest finalized
        // one back to the key table (xe_fp.tl)
        let o = xs_own(XFP_SITE);
        xfp_fin(o, hi);
    }
    let j = 0;
    while j < XFN_N fuel XFN_N {
        xfn_anc[j] = 0;
        j = j + 1;
    }
    // parent's ancestors: ours by their entries, any other through the
    // candidate store (a block the old path built, a peer's)
    let w = bufaddr(xpp_wd);
    mem_copy(w, parent, 32);
    let h = 0;
    while h < 128 fuel 128 {
        let a = xfn_find(w);
        if a < XFN_N {
            xfn_anc[a] = 1;
            mem_copy(w, bufaddr(xfn_par) + a * 32, 32);
        } else {
            let s = vt_find(w);
            if s >= VT_N {
                break;
            }
            mem_copy(w, bufaddr(vt_par) + s * 32, 32);
        }
        h = h + 1;
    }
    j = 0;
    while j < XFN_N fuel XFN_N {
        if xfn_on[j] == 1 && xfn_anc[j] == 0 {
            xfn_back(j);
        }
        j = j + 1;
    }
    xpp_l_fin = wsub(imp_now_us(), t0);
    pr_stg[PR_G_LRES] = xpp_l_fin;
    return 0;
}

// The sealed block's refs kept for xe_fin_poll, keyed by its digest.
@span(out, 32, parent, 32) fn xe_fin_keep(b: XeSealed, out: u64, parent: u64, num: u64) -> u64 {
    let n = xpp_n;
    if n > PR_MAXTX {
        rt_fatal(70);
        return 0;
    }
    if xfp_on() == 1 {
        // the kids its footprints interned freed with its number (xe_fp.tl)
        let o = xs_own(XFP_SITE);
        xfp_keep(o, num);
    }
    let i = xfn_find(out);
    if i < XFN_N {
        // the same block sealed again (asked again for the same view):
        // its refs are this selection's now
        xfn_back(i);
    }
    // a free entry, else the lowest block's (back to the queue)
    let f = XFN_N;
    let lo = XFN_N;
    let j = 0;
    while j < XFN_N fuel XFN_N {
        if xfn_on[j] == 0 && f == XFN_N {
            f = j;
        }
        if xfn_on[j] == 1 && (lo == XFN_N || xfn_num[j] < xfn_num[lo]) {
            lo = j;
        }
        j = j + 1;
    }
    if f == XFN_N {
        xfn_back(lo);
        f = lo;
    }
    if f >= XFN_N {
        return 0;
    }
    // entries whose refs the ring is about to overwrite: back to the queue
    let end = wadd(xfn_rt, n);
    j = 0;
    while j < XFN_N fuel XFN_N {
        if xfn_on[j] == 1 && wadd(xfn_off[j], XFN_RN) < end {
            xfn_back(j);
        }
        j = j + 1;
    }
    xfn_seq = wadd(xfn_seq, 1);
    let id = xfn_seq;
    let k = 0;
    while k < n fuel PR_MAXTX {
        let r = xe_ld32(bufaddr(xpp_refs) + k * 4);
        xe_st32(bufaddr(xfn_refs) + (wadd(xfn_rt, k) % XFN_RN) * 4, r);
        if r < XSV_N {
            xpp_own[r] = id;
        }
        k = k + 1;
    }
    mem_copy(bufaddr(xfn_dig) + f * 32, out, 32);
    mem_copy(bufaddr(xfn_par) + f * 32, parent, 32);
    xfn_num[f] = num;
    xfn_off[f] = xfn_rt;
    xfn_cnt[f] = n;
    xfn_id[f] = id;
    xfn_fz[f] = 0;
    xfn_on[f] = 1;
    xfn_rt = end;
    return 1;
}

// ---- the proposal ----

// A block on parent at view, timestamp ts_ms, through xe's pipeline: 1
// with its digest at out, else 0 (vt_propose_code; xpp_xfail 1 when its
// execution failed whole, its refs back to the queue). While it runs
// (xpp_busy), the blocks it imports itself (its ancestors, a round's
// re-execution, a seal verified as a peer's) take the generic import, not
// TL_XE_VERIFY's (xe_x3v.tl): x3's cells and arenas are this proposal's.
var xpp_busy: u64;
@run @span(parent, 32, out, 32) fn xg_propose(parent: u64, view: View, ts_ms: Millis, out: u64) -> u64 {
    xpp_busy = 1;
    let r = xg_propose1(parent, view, ts_ms, out);
    xpp_busy = 0;
    return r;
}

@span(parent, 32, out, 32) fn xg_propose1(parent: u64, view: View, ts_ms: Millis, out: u64) -> u64 {
    vt_init();
    pr_init();
    xsv_init();
    xpp_init();
    xpp_t0 = imp_now_us();
    pr_t0 = imp_now_ms();
    vt_n_propose = wadd(vt_n_propose, 1);
    pr_pre = 0;
    let g = 0;
    while g < PR_G_N fuel PR_G_N {
        pr_stg[g] = 0;
        g = g + 1;
    }
    xpp_xfail = 0;
    xe_fin_poll(parent);
    let tf = imp_now_us();
    xpp_l_fed = xe_src_v0_feed(0);
    xpp_l_feed = wsub(imp_now_us(), tf);
    pr_stg[PR_G_CLS] = xpp_l_feed;
    let nanc = pr_at_parent(parent, ts_ms);    // and the beneficiary from T14 (pr_fee_own)
    if nanc == VT_NONE {
        return xpp_fail(vt_propose_code);
    }
    let ts = ts_ms;
    if ts <= imp_p_ms {
        ts = wadd(imp_p_ms, 1);
    }
    let num = wadd(imp_p_number, 1);
    let sel = xe_sel_take(ts, view);
    pr_stg[PR_G_MERGE] = xpp_l_sel;
    mem_copy(bufaddr(xpp_par), parent, 32);
    let tx0 = imp_now_ms();
    let exe = xe_exec_run(sel, ts, view, nanc);
    let xms = wsub(imp_now_ms(), tx0);
    if exe == 0 {
        xpp_xfail = 1;
        xpp_n_xfail = wadd(xpp_n_xfail, 1);
        return xpp_fail(xpp_code);
    }
    let sealed = xe_seal_block(exe, parent, ts, view, out);
    if sealed == 0 {
        x3_sealed(0, out);
        xpp_back_all();
        return xpp_fail(vt_propose_code);
    }
    x3_sealed(1, out);               // TL_XE=3: the cache reflects this block
    xe_fin_keep(sealed, out, parent, num);
    let n = xpp_n;
    vt_propose_code = 0;
    pr_nsel = n;
    pr_gas = xpp_gas;
    pr_selcap = xpp_selcap;
    pr_ms_sel = xpp_l_sel / 1000;
    pr_ms_exec = xms;
    pr_ms = wsub(imp_now_ms(), pr_t0);
    if pr_ms > vt_build_ms_max {
        vt_build_ms_max = pr_ms;
    }
    if n > 0 {
        vt_n_prop_tx = wadd(vt_n_prop_tx, n);
        vt_n_prop_txblk = wadd(vt_n_prop_txblk, 1);
    }
    let once = x3_once_us();         // TL_XE=3: a cold cache's account fills, not learned
    let ex = 0;
    if xpp_l_exe > once {
        ex = xpp_l_exe - once;
    }
    if n > 0 && (n >= XPP_EST_N || n >= PR_EST_MIN || (xpp_selcap > 0 && xpp_selcap < PR_COLD && wmul(n, 8) >= wmul(xpp_selcap, 7))) {
        let xs = wmul(ex, 1000) / n;
        if xs > xpp_xs_max {
            xpp_xs_max = xs;
        }
        if xs > XPP_XNS_MAX {
            xs = XPP_XNS_MAX;
        }
        let zs = wmul(xpp_l_seal, 1000) / n;
        if xpp_xns == 0 {
            xpp_xns = xs;
            xpp_zns = zs;
        } else {
            xpp_xns = wadd(wmul(xpp_xns, 3), xs) / 4;
            xpp_zns = wadd(wmul(xpp_zns, 3), zs) / 4;
        }
    }
    xpp_l_n = n;
    xpp_n_prop = wadd(xpp_n_prop, 1);
    xpp_n_struck = wadd(xpp_n_struck, xpp_l_struck);
    xpp_n_cut = wadd(xpp_n_cut, xpp_l_cut);
    return 1;
}

fn xpp_fail(code: u64) -> u64 {
    vt_rewind();
    vt_propose_code = code;
    vt_n_propose_fail = wadd(vt_n_propose_fail, 1);
    pr_ms = wsub(imp_now_ms(), pr_t0);
    return 0;
}
