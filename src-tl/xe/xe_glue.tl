// xe/xe_glue.tl: node/val_glue.tl's vgl_vt_node_propose in a STATE_FILES=xe
// validator (scripts/node-devnet/build-validator.sh links it after
// val_glue.tl in place of node/val_glue_prop.tl; src-tl/xe/xe.files names
// it): a lone validator (vd_n <= 1) proposes through xe's pipeline
// (xe_pipe.tl xg_propose: selection popped from xe's ready source,
// execution behind xe_exec_run, seal from the kept raw bytes, finalization
// by refs) with no speculative child (vg_spec 0, as node/pipe_glue.tl's
// lone path); more validators keep the old path (node/propose.tl
// vt_node_propose) with TL_XE_MULTI=0 (default on: xe_pipe.tl xpp_multi, every
// validator proposes through xe when it leads, with no speculative child,
// and adds stale=, held= and fnote= to its XP lines), as does a proposal whose
// execution failed whole (its
// transactions back in xe's queue; xg_n_old counts them). After each xe
// proposal, before node_propose's P line, it prints
//   XP <view> <number> n=<transactions> sel_us= exe_us= seal_us= fin_us=
//     feed_us= (this call's stages on the thread: the selection's pop, the
//     execution with its receipts and state roots, the seal, the
//     finalization poll, the v0 feed from the mempool) fed=<records the
//     feed made> hint=<senders the records gave the execution>
//     rounds=<executions> struck=<failed, back to the queue's tail> cut=<
//     left for the next block> freed=<refs finalized> back=<refs of dead
//     blocks queued again> ready=<refs queued> live=<refs not free>
//     slow=<blocks verified as a peer's> old=<proposals the old path built>,
//     then the kernel's counters (xe_nb.tl xe_summary: xe= xe_tx= xe_pass= ...,
//     with TL_XE=1), TL_XE=3's (xe_x3.tl x3_summary) and the general
//     segment's footprints (xe_fp.tl xfp_summary: xfp_n= xfp_keys=
//     xfp_none= xfp_skip= xfp_full= xfp_freed= xfp_recl=) and, over disk3,
//     the store reads L waited for (xe_nst_d3.tl xn_lreads: l_sa= l_ss=
//     l_sus=)
// so scripts/engine/loadprof/breakdown.py-style tools read xe's own
// stages; the P line's t=, b=, s=, x=, cls_us (the feed), merge_us (the
// selection), lres_us (the finalization poll), root_us and seal_us are
// xe's too (xe_pipe.tl, and the @budget lines there).

@deterministic;

var xgg_k1: [u8; 8] = "n";
var xgg_k2: [u8; 8] = "sel_us";
var xgg_k3: [u8; 8] = "exe_us";
var xgg_k4: [u8; 8] = "seal_us";
var xgg_k5: [u8; 8] = "fin_us";
var xgg_k6: [u8; 8] = "feed_us";
var xgg_k7: [u8; 8] = "fed";
var xgg_k8: [u8; 8] = "hint";
var xgg_k9: [u8; 8] = "rounds";
var xgg_k10: [u8; 8] = "struck";
var xgg_k11: [u8; 8] = "cut";
var xgg_k12: [u8; 8] = "freed";
var xgg_k13: [u8; 8] = "back";
var xgg_k14: [u8; 8] = "ready";
var xgg_k15: [u8; 8] = "live";
var xgg_k16: [u8; 8] = "slow";
var xgg_k17: [u8; 8] = "old";
var xg_n_old: u64;


// The speculative child off for good (vg_spec is sticky): only a lone
// validator's xe path turns it off (node/pipe_glue.tl ppg_nospec).
@pre(n <= 1) fn xgg_nospec(n: u64) -> u64 {
    vg_spec = 0;
    return 0;
}

// TL_XE_FULL=1 (read once; default 0, the node input's cadence after every
// block, but 2 under TL_XE=3 and 4, where TL_XE_FULL=0 turns it off): after a
// block whose selection stopped at a cap (xe_pipe.tl xpp_l_full: the
// count, the build deadline's estimate, gas or bytes) or whose execution
// cut transactions back to the queue's head
// (xpp_l_cut), the source already holds the next block's worth, so the
// next call proposes at once (vg_block_ms 0, as node/pipe_glue.tl
// ppg_cadence after a full pending block) instead of waiting out the
// cadence with a full queue; after any other block, or a proposal that
// failed, the node input's cadence (vg_block_ms as read_in left it). The
// XP line then carries full=<proposals that skipped the cadence>.
// TL_XE_FULL=2: the cadence skipped only when the ready queue, after the
// block (its cuts back at the head), already holds a whole next block
// (xgg_q_full): as many refs as the selection's count cap, or, at the
// block's mean raw size, the selection's byte budget (PR_CAP - 65,536):
// so a full block is followed by a full one, not by the small block
// TL_XE_FULL=1 proposes from what arrived while it was built. Every
// TL_XE_FULL value adds stop=<why the selection stopped: 0 an empty
// source, 1 the count cap, 2 gas, 3 bytes> to the XP line.
var xgg_kfull: [u8; 16] = "TL_XE_FULL=";
var xgg_kxe: [u8; 8] = "TL_XE=";
var xgg_full: u64;                  // 0 unread, 1 off, 2 on, 3 on when the queue holds a block
var xgg_bms: u64;                   // the node input's cadence
var xgg_n_full: u64;
var xgg_k18: [u8; 8] = "full";
var xgg_k23: [u8; 8] = "stop";

fn xgg_full_init() -> u64 {
    if xgg_full == 0 {
        xgg_full = 1;
        let d = 0;
        if imp_env(bufaddr(xgg_kxe), 6, 0) >= 3 {
            d = 2;                  // TL_XE=3 and 4's default
        }
        let v = imp_env(bufaddr(xgg_kfull), 11, d);
        if v == 1 {
            xgg_full = 2;
        } else if v >= 2 {
            xgg_full = 3;
        }
        xgg_bms = vg_block_ms;
    }
    if xgg_full >= 2 {
        vg_block_ms = xgg_bms;
    }
    return xgg_full;
}

// 1 when the ready queue holds a whole block by the last selection's caps.
fn xgg_q_full() -> u64 {
    let q = xe_src_ready();
    if xpp_l_scap > 0 && q >= xpp_l_scap {
        return 1;
    }
    if xpp_l_sn == 0 || xpp_l_budget == 0 {
        return 0;
    }
    if wmul(q, xpp_l_sb) >= wmul(xpp_l_budget, xpp_l_sn) {
        return 1;
    }
    return 0;
}

// After a proposal that returned a block (ok 1): 0 when it was full.
fn xgg_full_after(ok: u64) -> u64 {
    if xgg_full < 2 {
        return 0;
    }
    vg_block_ms = xgg_bms;
    if ok != 1 {
        return 0;
    }
    let skip = 0;
    if xgg_full == 2 && (xpp_l_full == 1 || xpp_l_cut > 0) {
        skip = 1;
    }
    if xgg_full == 3 {
        skip = xgg_q_full();
    }
    if skip == 1 {
        vg_block_ms = 0;
        xgg_n_full = wadd(xgg_n_full, 1);
    }
    return 0;
}

// TL_XE_MULTI (default on) on a validator of several: the speculative child off for
// good (it builds through the old path, which xe's proposals replace) and
// a child an earlier view's verification forked killed (node/propose.tl
// pr_fx_reap).
var xgg_k19: [u8; 8] = "stale";
var xgg_k20: [u8; 8] = "held";
var xgg_k21: [u8; 8] = "fnote";
var xgg_k22: [u8; 8] = "fhx";
@pre(n > 1) fn xgg_nospec_multi(n: u64) -> u64 {
    if vg_spec != 0 {
        vg_spec = 0;
        pr_fx_reap(0);
    }
    return 0;
}

@budget(stage=xe_glue, us_tx=0.3, ratchet=5.0, field=P.wait_us-P.b*1000, per=P.t)
@span(parent, 32, out, 32) fn vgl_vt_node_propose(parent: u64, view: View, ts_ms: Millis, out: u64) -> u64 {
    let nv = vd_n;
    xpp_nv = nv;                    // xpp_multi_on's count (xe_pipe.tl)
    if nv > 1 {
        pr_cls_skip = 0;             // peers' blocks' verification takes the classified senders (node/voter.tl)
        if xpp_multi_on() == 0 {
            return vt_node_propose(parent, view, ts_ms, out);
        }
        xgg_nospec_multi(nv);
    } else {
        pr_cls_skip = 1;             // xe takes senders only: no classification (node/propose.tl pr_cls_skip)
        xgg_nospec(nv);
    }
    xgg_full_init();
    let r = xg_propose(parent, view, ts_ms, out);
    xgg_full_after(r);
    if r != 1 {
        if xpp_xfail == 1 {
            // its execution failed whole: the old path builds this one
            xg_n_old = wadd(xg_n_old, 1);
            return vt_node_propose(parent, view, ts_ms, out);
        }
        return r;
    }
    let s = vt_find(out);
    put('X');
    put('P');
    put(' ');
    put_num(view);
    put(' ');
    if s < VT_N {
        put_num(vt_num[s]);
    }
    vg_kv(bufaddr(xgg_k1), 8, xpp_l_n);
    vg_kv(bufaddr(xgg_k2), 8, xpp_l_sel);
    vg_kv(bufaddr(xgg_k3), 8, xpp_l_exe);
    vg_kv(bufaddr(xgg_k4), 8, xpp_l_seal);
    vg_kv(bufaddr(xgg_k5), 8, xpp_l_fin);
    vg_kv(bufaddr(xgg_k6), 8, xpp_l_feed);
    vg_kv(bufaddr(xgg_k7), 8, xpp_l_fed);
    vg_kv(bufaddr(xgg_k8), 8, xpp_l_hint);
    vg_kv(bufaddr(xgg_k9), 8, xpp_l_rounds);
    vg_kv(bufaddr(xgg_k10), 8, xpp_l_struck);
    vg_kv(bufaddr(xgg_k11), 8, xpp_l_cut);
    vg_kv(bufaddr(xgg_k12), 8, xpp_l_freed);
    vg_kv(bufaddr(xgg_k13), 8, xpp_l_back);
    vg_kv(bufaddr(xgg_k14), 8, xe_src_ready());
    vg_kv(bufaddr(xgg_k15), 8, xe_src_live());
    vg_kv(bufaddr(xgg_k16), 8, xpp_n_slow);
    vg_kv(bufaddr(xgg_k17), 8, xg_n_old);
    if xgg_full >= 2 {
        vg_kv(bufaddr(xgg_k18), 8, xgg_n_full);
    }
    vg_kv(bufaddr(xgg_k23), 8, xpp_l_stop);
    if xpp_multi == 2 {
        vg_kv(bufaddr(xgg_k19), 8, xpp_l_gone);
        vg_kv(bufaddr(xgg_k20), 8, xpp_l_held);
        vg_kv(bufaddr(xgg_k21), 8, xpp_n_fnote);
    }
    vg_kv(bufaddr(xgg_k22), 8, xpp_n_fhx);
    xe_summary();                   // the kernel's counters (src-tl/xe/xe_nb.tl; nothing with TL_XE off)
    x3_summary();                   // TL_XE=3's (src-tl/xe/xe_x3.tl)
    x3v_summary();                  // TL_XE_VERIFY=1's (src-tl/xe/xe_x3v.tl)
    xfp_summary();                  // the general segment's footprints (src-tl/xe/xe_fp.tl)
    xn_lreads();                    // store reads on L over disk3 (src-tl/xe/xe_nst_d3.tl)
    put(10);
    return 1;
}

// Startup (node/val_glue.tl node_start calls it first, before any fork):
// xe's first-use buffers made now instead of at the block path's first call
// into each accessor. Each accessor only maps (nd_mmap: MAP_PRIVATE |
// MAP_NORESERVE, untouched until xe writes it) or takes a few KiB of the
// arena (nd_alloc), so no page is touched that a run would not touch; a
// process forked after this inherits the untouched private mapping, which
// holds what a fresh mapping of its own held (zeroes). xpp_init also hashes
// two one-byte constants into its 32-byte roots, and xo_jit_init writes
// its one page of constant code (read+exec after: the front workers and
// admission, forked after this, run the same bytes from it). xsv_init's
// slabs are MAP_SHARED with TL_XE=4 (for the sealer, forked later): the
// workers forked after this inherit them untouched and never use them (the
// leader's feed and proposal are their only users), and its free list is
// no longer written out (xsv_lo). Not here: x4_start (it forks the sealer
// process at the first hot segment).
@init fn xe_warm() -> u64 {
    xe_mm();
    xe_recm();
    xe_tsm();
    xe_gm();
    xe_kam();
    xe_wsm();
    xe_rtm();
    xe_rt2m();
    xe_bltm();
    xe_sbm();
    xe_shb();
    xi_tabm();
    xi_accm();
    xi_tokm();
    xi_fixm();
    xi_okp(0);
    x3_accm();
    x3_tsm();
    x3_rmm();
    x3_rsm();
    x3_hdm();
    x3_hlm();
    x3_dlm();
    x3_sbm();
    x3_resm();
    x3_tmpm();
    x3_stpb(0);
    x3_stsl(0);
    x3_mkm();
    xpp_init();
    xo_jit_init();
    xsv_init();
    return 0;
}
