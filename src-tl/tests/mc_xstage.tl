// mc_xstage: the TL_XE=4 stage framework (src-tl/xe/xe_stage.tl, run
// instrumented by tests/conc/inst.pl) under the model checker
// (src-tl/tests/mc.tl). Every schedule up to PB preemptions of the real
// xsg_ code:
//
//   mc_xstage E NP0 DROP PB RUNS TOUT
//     L (participant 0) registers the stages' processes (xsg_add), then
//     posts epochs 1..E (xsg_wait_free, the slot's block number, xsg_post)
//     and at the end waits for the seal stage's last epoch (xsg_wait_done)
//     and reads its output. Stage 0 ("roots") runs NP0 processes
//     (participants 1..NP0): each takes every epoch (xsg_next), reads the
//     slot's block number, process 0 writes the stage's output, and each
//     marks the epoch done (xsg_done). Stage 1 ("seal", the last
//     participant) takes every epoch, waits for stage 0's output
//     (xsg_wait_done), reads it, writes its own and marks it done.
//     DROP 1: L posts 1 and 2, drops 2 back to 1 (xsg_drop), then posts 3
//     (E is 3).
//
// Checks: the slots' headers and output areas are data (races: L reuses
// slot E % XSG_NB only once every stage process finished E - XSG_NB; a
// stage reads another's output only once it finished); every shared word
// has one writer; check 1: a stage read a slot holding another epoch;
// check 2: the seal stage read a roots output of another epoch; check 3:
// L read a seal output of another epoch, or its wait failed.
//
// Shims (tests/conc/xstage.files): XSG_NB is 2 (so epoch 3 reuses
// epoch 1's slot), the waits spin 0 polls before they sleep (xsg_spin),
// the stage processes are registered with pid 0 (the model checker forks
// them; xsg_alive's wait4 skips pid 0), and xe_cp32 (xe/xe_nb.tl, which
// xsg_sealed calls) is copied here.

var ms_e: u64;
var ms_np0: u64;
var ms_drop: u64;

@total @span(d, 32, s, 32) fn xe_cp32(d: u64, s: u64) -> u64 {
    store64(d, load64(s));
    store64(d + 8, load64(s + 8));
    store64(d + 16, load64(s + 16));
    store64(d + 24, load64(s + 24));
    return 0;
}

@trusted("mc harness: the run root's setup with the real xe_stage code: the region (xsg_open), then its ranges") fn mch_setup() -> u64 {
    xsg_open();
    xsg_spin = 0;
    let m = xsg_m();
    // the control words and the stage processes' lines
    mc_shared(m, XSG_CTLB);
    let s = 0;
    while s < XSG_NB && s < 8 fuel 8 {
        let b = m + XSG_CTLB + XSG_SLOTB * s;
        mc_data(b, 256);
        mc_data(b + XSG_B_OUT, 2 * XSG_OUTB);
        s = s + 1;
    }
    return 0;
}

@trusted("mc harness") fn mch_np() -> u64 {
    return ms_np0 + 2;
}

@trusted("mc harness: L on the real xe_stage code") fn ms_leader() -> u64 {
    let p = 0;
    while p < ms_np0 && p < 4 fuel 4 {
        xsg_add(0, p, 0);
        p = p + 1;
    }
    xsg_add(1, 0, 0);
    let e = 1;
    while e <= ms_e && e < 64 fuel 64 {
        xsg_wait_free(e);
        let s = xsg_slot(e);
        mc_hst(s + XSG_B_NUM, wmul(e, 7));
        xsg_post(e);
        if ms_drop == 1 && e == 2 {
            xsg_drop(2, 1);
        }
        e = e + 1;
    }
    if xsg_wait_done(1, ms_e) != 1 {
        mc_fail(3, ms_e, 0);
    }
    let v = mc_hld(xsg_out(ms_e, 1));
    if v != wmul(ms_e, 13) {
        mc_fail(3, ms_e, v);
    }
    mc_result(v);
    return 0;
}

@trusted("mc harness: stage 0's process p on the real xe_stage code") fn ms_roots(p: u64) -> u64 {
    let last = 0;
    while last < ms_e && last < 64 fuel 64 {
        let e = xsg_next(0, p, last);
        let v = mc_hld(xsg_slot(e) + XSG_B_NUM);
        if v != wmul(e, 7) {
            mc_fail(1, e, v);
        }
        if p == 0 {
            mc_hst(xsg_out(e, 0), wmul(e, 11));
        }
        xsg_done(0, p, e);
        last = e;
    }
    return 0;
}

@trusted("mc harness: stage 1 on the real xe_stage code") fn ms_seal() -> u64 {
    let last = 0;
    while last < ms_e && last < 64 fuel 64 {
        let e = xsg_next(1, 0, last);
        let v = mc_hld(xsg_slot(e) + XSG_B_NUM);
        if v != wmul(e, 7) {
            mc_fail(1, e, v);
        }
        if xsg_wait_done(0, e) == 1 {
            let r = mc_hld(xsg_out(e, 0));
            if r != wmul(e, 11) {
                mc_fail(2, e, r);
            }
        }
        mc_hst(xsg_out(e, 1), wmul(e, 13));
        xsg_done(1, 0, e);
        last = e;
    }
    return 0;
}

@trusted("mc harness") fn mch_proc(p: u64) -> u64 {
    if p == 0 {
        return ms_leader();
    }
    if p <= ms_np0 {
        return ms_roots(p - 1);
    }
    return ms_seal();
}

fn main() -> u64 {
    ms_e = mv_argnum(1, 2);
    ms_np0 = mv_argnum(2, 1);
    ms_drop = mv_argnum(3, 0);
    let pb = mv_argnum(4, 2);
    let runs = mv_argnum(5, 1000000);
    let tout = mv_argnum(6, 0);
    if ms_e == 0 || ms_e > 16 || ms_np0 == 0 || ms_np0 > 2 {
        return 2;
    }
    if ms_drop == 1 {
        ms_e = 3;
    }
    if runs == 0 {
        runs = 1000000;
    }
    mc_set_shard(mv_argnum(18, 0), mv_argnum(19, 1));
    let r = mc_explore(pb, runs, tout, 1);
    if mv_argnum(20, 0) == 1 {
        mc_dump_cov(2);
    }
    return r;
}
