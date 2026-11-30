// node/val_glue.tl's vgl_vt_node_propose in a PIPE_PROPOSE=1 validator
// (scripts/node-devnet/build-validator.sh links it after node/pipe.tl and the
// store's pipe_st_*.tl in place of node/val_glue_prop.tl): with TL_PIPE=1
// a lone validator proposes through node/pipe.tl's pp_propose, on the
// node's cadence (ppg_cadence, below: the next block closes the node
// input's vg_block_ms after the pending one closed, or at once when that
// one stopped at a size or deadline cap) and with no speculative child
// (vg_spec 0); more than one validator idles the
// pipeline (out of its first version) and keeps main's speculative child
// (vg_spec as the node input set it). Our own DKG dealer log in a
// proposal's extra data is carried (pp_xok; node/pipe.tl "Extra data"). Before node_propose's P line, each
// pipelined proposal prints
//   PP <view> <number> piped=<1: executed in an earlier call> pre_ms=<the
//     next block's execution ahead> nt=<its transactions> wait_us=<the wait
//     for this block's root> seal_us=<its real seal> fresh= pre= reexec=
//     drop= idle= local= empty= (pp_n_* totals: idle the calls left to
//     vt_node_propose, empty those of them with nothing to select)
//     full=<1: the next block stopped at a size or deadline cap, so the
//     next call does not wait for the cadence (pp_last_full)>
//     why=<the last call's reason it went the old way, node/pipe.tl
//     PP_W_*: 2 extra data not ours to carry, 6 an empty pool; 0 none>,
//     then this call's time on the
//     thread by stage (us): sel_us= exe_us= (the selections, and the
//     executions with their transactions and receipts roots), dfr_us=
//     psl_us= (the roots deferred, the provisional seals), call_us= (the
//     whole call; wait_us and seal_us are of it), rx= rxhit= (finalized
//     blocks executed again for their receipts, and receipts found kept:
//     node/voter.tl vt_n_rx, vt_n_rxhit), hx= hxhit= (blocks whose hashes
//     the seal kept, finalizations that found them: pp_n_hx, mp_n_hxhit)
// and the P line's pre= is 3 for a block executed in an earlier call (its
// root_us the root wait, seal_us the real seal).
// Every proposal it returns, pipelined or not, is first kept in
// JOURNAL.cand (node/pipe_cand.tl ppc_keep, fdatasync'd: the voter journals
// its notarize vote for it once this returns; one that could not be kept
// is declined, 0 with vt_propose_code 96), and the first call after a
// start restores the blocks kept there above the committed tip (ppc_init),
// so a restart never holds a notarize vote for a block it cannot serve.

@deterministic;

var ppg_have: u64;
var ppg_bms: u64;                  // the node input's cadence (vg_block_ms before the pipeline)
var ppg_k1: [u8; 8] = "piped";
var ppg_k2: [u8; 8] = "pre_ms";
var ppg_k3: [u8; 8] = "nt";
var ppg_k4: [u8; 8] = "wait_us";
var ppg_k5: [u8; 8] = "seal_us";
var ppg_k6: [u8; 8] = "fresh";
var ppg_k7: [u8; 8] = "pre";
var ppg_k8: [u8; 8] = "reexec";
var ppg_k9: [u8; 8] = "drop";
var ppg_k10: [u8; 8] = "idle";
var ppg_k11: [u8; 8] = "local";
var ppg_k12: [u8; 8] = "empty";
var ppg_k13: [u8; 8] = "why";
var ppg_k14: [u8; 8] = "sel_us";
var ppg_k15: [u8; 8] = "exe_us";
var ppg_k16: [u8; 8] = "dfr_us";
var ppg_k17: [u8; 8] = "psl_us";
var ppg_k18: [u8; 8] = "call_us";
var ppg_k19: [u8; 8] = "rx";
var ppg_k20: [u8; 8] = "rxhit";
var ppg_k21: [u8; 8] = "hx";
var ppg_k22: [u8; 8] = "hxhit";
var ppg_k23: [u8; 8] = "full";

// The cadence the next call waits for (vg_block_ms, read by
// node/val_glue.tl vg_pace_wait before node_propose builds): a block
// closes when its selection runs, so under the pipeline the pending block
// (executed ahead in this call) closed in this call, at its header
// timestamp, and the next one closes the node input's cadence (ppg_bms)
// after it, less the lead the plain node takes (the last build's ms, at
// most half the cadence): the same interval as the plain node's between
// a parent and its child. A block every call instead (vg_block_ms 0 while
// the pool had entries) cut one every ~51 ms with ~850 transactions under
// txgen's load, each paying a block's fixed costs: 12,761 tx/s against
// the plain node's 16,795 (docs/REAL_STATE.md, "Pipelined disk3 under
// load"). When the pending block stopped at a size or deadline cap
// (node/pipe.tl pp_pend_full: its selection's cap, a full block or the
// build deadline's cut), the pool already held a block's worth: 0, the
// next call proposes at once (the build bench's whole pool pipelines).
// With no block pending (an idle pool, or one the pipeline left to the
// old path) the cadence after the returned block as before, so empty
// blocks do not follow back to back (d90e57f4). vg_pace_wait waits until
// the parent's timestamp (to, the returned block's: the next call's
// parent) plus vg_block_ms less min(pr_ms, vg_block_ms / 2); the value
// returned makes that the pending block's timestamp (tp) plus the
// cadence less min(pr_ms, cadence / 2).
@span(out, 32) fn ppg_cadence(out: u64) -> u64 {
    let c = ppg_bms;
    if c == 0 || pp_tok[0] == 0 {
        return c;
    }
    if pp_pend_full() == 1 {
        return 0;
    }
    let s = vt_find(out);
    if s >= VT_N {
        return c;
    }
    let to = vt_ms[s];
    let tp = pp_pend_ms();
    if tp <= to {
        return c;
    }
    let l = pr_ms;
    if l > c / 2 {
        l = c / 2;
    }
    // t: the wait's end after to; V with V - min(pr_ms, V / 2) = t
    let t = wsub(wadd(wsub(tp, to), c), l);
    if t <= pr_ms {
        return wadd(t, t);
    }
    return wadd(t, pr_ms);
}

// The speculative child off (node/val_glue.tl vg_spec): only a lone
// validator's pipeline replaces it, n the validator count (vd_n). vg_spec
// is sticky (set once from VG_SPEC or the node input's P line), so turning
// it off in a call that then gave a network of several validators to the
// old path took main's speculative builds (vg_spec_want) from every
// later view; @pre(n <= 1) makes a call outside the lone path error
// 72 (bugrev/pipe_spec_multi).
@pre(n <= 1) fn ppg_nospec(n: u64) -> u64 {
    vg_spec = 0;
    return 0;
}

@budget(stage=glue, us_tx=0.3, ratchet=0.5, field=P.wait_us-PP.call_us, per=P.t)
@span(parent, 32, out, 32) fn vgl_vt_node_propose(parent: u64, view: View, ts_ms: Millis, out: u64) -> u64 {
    pp_init();
    // the blocks our journal may have voted for, held again after a restart
    // (node/pipe_cand.tl): the voter asks again, with the parent known
    if ppc_init() == 1 {
        vt_propose_code = PPC_E_RESTORED;
        return 0;
    }
    if ppc_die_h != 0 {
        let ps = vt_find(parent);
        if ps < VT_N && (vt_have_tip == 0 || vt_num[ps] > vt_tip_num) {
            ppc_die(4, vt_num[ps]);
        }
    }
    if pp_on == 0 {
        if pp_xpropose(parent, view, ts_ms, out) != 1 {
            return 0;
        }
        let k = ppc_keep(out);
        if k != 1 {
            return 0;
        }
        return ppc_voted(k);
    }
    // the node input's cadence, kept for ppg_cadence
    if ppg_have == 0 {
        ppg_have = 1;
        ppg_bms = vg_block_ms;
    }
    vg_block_ms = ppg_bms;
    let nv = vd_n;
    if nv > 1 {
        pp_flush();
        pp_n_idle = wadd(pp_n_idle, 1);
        if pp_xpropose(parent, view, ts_ms, out) != 1 {
            return 0;
        }
        let k = ppc_keep(out);
        if k != 1 {
            return 0;
        }
        return ppc_voted(k);
    }
    ppg_nospec(nv);
    // our own DKG dealer log (node/val_glue.tl node_propose, vg_can_log:
    // below the epoch's boundary) changes no execution: the pipeline
    // carries it in the header it seals (node/pipe.tl, "Extra data");
    // an outcome or any other extra data stays the old path
    pp_xok = 0;
    if vt_extra_n != 0 && vt_extra_n == vd_dlogn && vt_extra == bufaddr(vd_dlog) {
        pp_xok = 1;
    }
    let r = pp_propose(parent, view, ts_ms, out);
    pp_xok = 0;
    if r != 1 {
        return r;
    }
    vg_block_ms = ppg_cadence(out);
    if pp_last_piped == 1 {
        pr_pre = 3;
    }
    let s = vt_find(out);
    put('P');
    put('P');
    put(' ');
    put_num(view);
    put(' ');
    if s < VT_N {
        put_num(vt_num[s]);
    }
    vg_kv(bufaddr(ppg_k1), 8, pp_last_piped);
    vg_kv(bufaddr(ppg_k2), 8, pp_last_pre_ms);
    vg_kv(bufaddr(ppg_k3), 8, pp_last_nt);
    vg_kv(bufaddr(ppg_k4), 8, pp_last_wait_us);
    vg_kv(bufaddr(ppg_k5), 8, pp_last_seal_us);
    vg_kv(bufaddr(ppg_k6), 8, pp_n_fresh);
    vg_kv(bufaddr(ppg_k7), 8, pp_n_pre);
    vg_kv(bufaddr(ppg_k8), 8, pp_n_reexec);
    vg_kv(bufaddr(ppg_k9), 8, pp_n_drop);
    vg_kv(bufaddr(ppg_k10), 8, pp_n_idle);
    vg_kv(bufaddr(ppg_k11), 8, pp_n_local);
    vg_kv(bufaddr(ppg_k12), 8, pp_n_empty);
    vg_kv(bufaddr(ppg_k23), 8, pp_last_full);
    vg_kv(bufaddr(ppg_k13), 8, pp_why);
    vg_kv(bufaddr(ppg_k14), 8, pp_c_sel);
    vg_kv(bufaddr(ppg_k15), 8, pp_c_exe);
    vg_kv(bufaddr(ppg_k16), 8, pp_c_dfr);
    vg_kv(bufaddr(ppg_k17), 8, pp_c_psl);
    vg_kv(bufaddr(ppg_k18), 8, pp_c_call);
    vg_kv(bufaddr(ppg_k19), 8, vt_n_rx);
    vg_kv(bufaddr(ppg_k20), 8, vt_n_rxhit);
    vg_kv(bufaddr(ppg_k21), 8, pp_n_hx);
    vg_kv(bufaddr(ppg_k22), 8, mp_n_hxhit);
    put(10);
    // durable before the voter journals its notarize vote for it; a
    // proposal not kept is declined (vt_propose_code PPC_E_UNKEPT)
    let k = ppc_keep(out);
    if k != 1 {
        return 0;
    }
    return ppc_voted(k);
}
