// mc_xh: the shard pool's control page (src-tl/xe/xe_pool.tl, run
// instrumented by tests/conc/inst.pl) under the model checker
// (src-tl/tests/mc.tl). The pool's own fork is not used: the checker forks
// the participants, participant 0 is the leader L (shard 0) and participant
// s the worker of shard s, each made a shard as xh_child makes one (its
// xh_me and its pid word; no pinning). Every schedule up to PB preemptions:
//
//   mc_xh pool W R K A PB RUNS TOUT   L and W workers run R rounds of K
//       steps each (xh_post, xh_gather, xh_release, xh_finish; xh_take,
//       xh_arrive, xh_rest), then a stop round (xh_stop). Workers 1..A take
//       part in the steps; workers past A only take each round and rest at
//       once (xe_par's shards past the block's P: their rest mark satisfies
//       every gather of the round). At step k of round r a worker writes
//       16 r + k to its slot of a data page before it arrives; L, past the
//       gather, reads every slot (check 1), writes its own slot and
//       releases the step with decision r + k; the worker checks the
//       decision (check 2) and reads L's slot (check 3). The slots are data
//       (races: the barrier's edges must order them), every word of the
//       control page has one writer, and with TOUT 0 no futex wait times
//       out, so a lost wake deadlocks. The round's argument word 0 is r
//       (check 4).
//   mc_xh pool W R K A PB RUNS TOUT D   the same with worker D (1..W) dying
//       (mc_die) as it reaches its first step: the leader, back from a nap
//       in its gather (a futex timeout: TOUT 1 or more), finds it exited
//       (xh_alive's wait4 poll) and halts.
//
// Shim (tests/conc/xh.files): xh_alive's wait4(pid, WNOHANG) of a worker
// reads the participant's state (the checker forks the workers; xh_pids
// stays 0).

var mh_w: u64;
var mh_r: u64;
var mh_k: u64;
var mh_a: u64;
var mh_die: u64;
var mh_chk: u64;
var mh_arg: [u8; 16];

@trusted("mc harness: the run root's setup with the real xe_pool code; the control page's pid and wait-time words are statistics (quiet)") fn mch_setup() -> u64 {
    if xh_open(mh_w + 1, 0) != 0 {
        exit(96);
    }
    mc_shared(xh_ctl, XH_CTLB);
    mc_quiet(xh_ctl + XH_C_LWAIT, 8);
    let s = 0;
    while s <= mh_w && s < XH_PMAX fuel XH_PMAX {
        mc_quiet(xh_ctl + xh_line(s) + XH_S_PID, 16);
        s = s + 1;
    }
    mh_chk = xo_map(4096, XO_POP);
    mc_data(mh_chk, 4096);
    return 0;
}

// A reaped exit orders everything worker s did before the reaper's next
// step (its vector clock joins L's), as wait4 does: 1 once it died.
@trusted("mc harness: xh_alive's wait4(worker, WNOHANG): 1 once worker s's participant died") fn mch_reaped(s: u64) -> u64 {
    if s == 0 || s >= MC_MAXP || mc_alive(s) == 1 {
        return 0;
    }
    if mc_me != 0 {
        mc_join(mc_me - 1, MC_PB0 + MC_PBW * s + PS_VC);
    }
    return 1;
}

@trusted("mc harness") fn mch_np() -> u64 {
    return mh_w + 1;
}

@trusted("mc harness: the leader's rounds on the real xe_pool code") fn mh_lead() -> u64 {
    xh_wr(xh_line(0) + XH_S_PID, xo_getpid());
    let o = xh_own();
    let sum = 0;
    let r = 1;
    while r <= mh_r && r < 64 fuel 64 {
        xh_setarg(0, r);
        let lv = xh_post(o, XH_OP_RUN);
        if lv == 0 {
            mc_fail(5, r, 0);
            return 0;
        }
        let k = 1;
        while k <= mh_k && k < XH_K_REST fuel XH_K_REST {
            xh_gather(lv, k);
            let s = 1;
            while s <= mh_a && s < XH_PMAX fuel XH_PMAX {
                let v = mc_hld(mh_chk + 128 * s);
                if v != 16 * r + k {
                    mc_fail(1, s, v);
                }
                sum = wadd(sum, v);
                s = s + 1;
            }
            mc_hst(mh_chk, 16 * r + k);
            xh_release(lv, k, r + k);
            k = k + 1;
        }
        xh_finish(lv);
        r = r + 1;
    }
    xh_stop(o);
    mc_result(sum);
    return 0;
}

@trusted("mc harness: worker s's rounds on the real xe_pool code (xy_worker's shape)") fn mh_work(s: u64) -> u64 {
    if s == 0 || s >= XH_PMAX {
        exit(96);
    }
    xh_me = s;
    xh_wr(xh_line(s) + XH_S_PID, xo_getpid());
    let o = xh_own();
    if xh_shard(o) != s {
        mc_fail(6, s, 0);
        return 0;
    }
    let last = 0;
    let r = 0;
    while r < 64 fuel 64 {
        let g = xh_take(o, last);
        if g == 0 {
            return 0;
        }
        r = r + 1;
        if xh_arg(0) != r {
            mc_fail(4, r, xh_arg(0));
        }
        if s <= mh_a {
            let k = 1;
            while k <= mh_k && k < XH_K_REST fuel XH_K_REST {
                if s == mh_die {
                    mc_die();
                }
                mc_hst(mh_chk + 128 * s, 16 * r + k);
                let dec = xh_arrive(g, s, k);
                if dec != r + k {
                    mc_fail(2, k, dec);
                }
                let v = mc_hld(mh_chk);
                if v != 16 * r + k {
                    mc_fail(3, k, v);
                }
                k = k + 1;
            }
        }
        last = xh_rest(g, s);
    }
    return 0;
}

@trusted("mc harness") fn mch_proc(p: u64) -> u64 {
    if p == 0 {
        return mh_lead();
    }
    return mh_work(p);
}

@trusted("the argv intrinsic: at most 12 bytes of argument 1 into the 16-byte mh_arg; its length") fn mh_argv1() -> u64 {
    return argv(1, mh_arg, 0, 12);
}

fn main() -> u64 {
    if argc() < 2 || mh_argv1() == 0 || mh_arg[0] != 'p' {
        return 2;
    }
    mh_w = mv_argnum(2, 2);
    mh_r = mv_argnum(3, 1);
    mh_k = mv_argnum(4, 1);
    mh_a = mv_argnum(5, 2);
    let pb = mv_argnum(6, 2);
    let runs = mv_argnum(7, 1000000);
    let tout = mv_argnum(8, 0);
    mh_die = mv_argnum(9, 0);
    if mh_w == 0 || mh_w >= MC_MAXP || mh_r == 0 || mh_k >= XH_K_REST || mh_a > mh_w {
        return 2;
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
