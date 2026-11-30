// mc_xtopo: the xe engine's process topology (src-tl/xe/xe_topo.tl, run
// instrumented by tests/conc/inst.pl, with xe_ring.tl's phase-A barrier)
// under the model checker (src-tl/tests/mc.tl). Every schedule up to PB
// preemptions of the real xn_ code:
//
//   mc_xtopo MODE NS B N POLLS KIND PB RUNS TOUT DIE
//     MODE p  the shard pool alone: L and NS shards (participants 0..NS),
//             the start gate open before the fork. L posts B blocks of N
//             inputs (xn_blk_post), waits for them (xn_blk_wait) and joins
//             them (xn_blk_join), then stops the pool (xn_stop) and leaves
//             (xn_leave); each shard takes every block (xn_epoch_wait,
//             xn_epoch_begin), reads its inputs, writes its result, meets
//             the others at the phase-A barrier (xn_phase_a,
//             xn_phase_wait), reads every shard's result and ends the block
//             (xn_epoch_end), then leaves once it sees the stop.
//     MODE t  the start gate, the stop and the supervision alone: the
//             supervisor (participant 0, xn_supervise), L (participant 1)
//             and a cold role Z (participant 2; the table "L:0 Z:1", no
//             pool). Each role starts through xn_child (READY, then the
//             wait for GO, which the supervisor sets once every READY is
//             up); L stops (xn_stop) and leaves, Z leaves once it sees the
//             stop (xn_leave); the supervisor reaps both and returns 0.
//             DIE 1: Z dies before it leaves, 2: L dies before its stop,
//             3: Z leaves with code 3 before the stop: the supervisor must
//             see it, kill the other role and return XN_DEAD.
//     MODE f  the pool behind the supervisor: participant 0 the
//             supervisor, then L and the NS shards as in mode p (B blocks;
//             0 is the start and the pool's stop alone). DIE 1: shard 0
//             dies before it ends block 1, 2: L dies right after it posts
//             block 1.
//   NS shards (2: the pool's barrier token, xq_btok, needs two), B blocks,
//   N inputs a block, POLLS polls before a wait sleeps (xn_wait1,
//   xq_bstep), KIND the barrier (0 flat, 1 central), TOUT 0: no futex wait
//   times out, so a lost wake deadlocks.
//
// Checks: the pool's command words (block, base, n, kind) and the inputs
// and results are data (races: a shard reads them only between
// xn_epoch_begin and xn_epoch_end, L writes them only after it joined);
// every shared word has one writer; check 1: a shard read an input of
// another block; check 2: a shard read a result of another block after the
// barrier; check 3: L read a result of another block after the join;
// check 4: the supervisor's verdict (0, or XN_DEAD when a role died);
// check 5: a role left with a nonzero code; check 9: every role still
// running sleeps on a futex and no store is in flight while the supervisor
// polls (only a timeout would move the topology on: a lost wake); the
// shard's own xn_epoch_begin halts (crash) on a generation it did not
// expect.
//
// Shims (tests/conc/xtopo.files): xn_start's fork returns a pid that
// names the role (the model checker forks the participants), xn_kill marks
// the participant dead, xn_supervise's wait4 reads the participants' ends,
// xn_exit returns its code instead of exiting, and the supervisor's 1 ms
// nap on XN_C_DEAD (a futex word nothing wakes) is a yield.

var mt_mode: u64;
var mt_ns: u64;
var mt_b: u64;
var mt_n: u64;
var mt_polls: u64;
var mt_kind: u64;
var mt_die: u64;
var mt_inp: u64;            // N inputs: block * 1000 + i (L writes, shards read)
var mt_res: u64;            // shard k's result at 128 k: block * 10 + k
var mt_hq: u64;             // harness page: role r's exit code + 1 at 8 r (quiet)
var mt_forks: u64;
var mt_seen: [u64; 16];     // the supervisor: role r's end reported
var mt_arg: [u8; 16];

const MT_PID0 = 1000000;    // the pid xn_start's fork shim gives role r: MT_PID0 + r

// ---- shims the instrumented xe_topo.tl calls ----

@trusted("mc harness: xn_start's fork: the participants are forked by the model checker; role r's pid is MT_PID0 + r") fn mch_fork() -> u64 {
    mt_forks = mt_forks + 1;
    return MT_PID0 + mt_forks;
}

// The participant of role r: r - 1 in mode p, else r (participant 0 is
// the supervisor).
@trusted("mc harness") fn mt_part(r: u64) -> u64 {
    if mt_mode == 'p' {
        return r - 1;
    }
    return r;
}

@trusted("mc harness: xn_kill(pid): the role's participant dies (its buffered stores lost), as SIGKILL would") fn mch_kill(pid: u64) -> u64 {
    if pid <= MT_PID0 || pid > MT_PID0 + 16 {
        return 0;
    }
    let q = mt_part(pid - MT_PID0);
    if mc_alive(q) == 1 {
        pws(q, PS_BH, pw(q, PS_BT));
        pws(q, PS_STATE, MCP_DEAD);
        mc_ev(q, ME_EXIT, 2, 0, 0);
    }
    return 0;
}

// xn_exit's exit (XnChild's drain, which never returns): the code into the
// harness page for the supervisor (check 5 when it is not 0), then the
// participant ends as mc_part ends it.
@trusted("mc harness: xn_exit's exit: the code into the harness page, then the participant's end (mc_part's), then the exit") fn mch_exit(code: u64) -> ! {
    mt_end(code);
    return xo_exit(code);
}

@trusted("mc harness: the end of the participant that calls xn_exit") fn mt_end(code: u64) -> u64 {
    let r = xq_role();
    if r < 16 && mt_hq != 0 {
        store64(mt_hq + 8 * mt_part(r), code + 1);
    }
    if mc_me != 0 {
        let p = mc_me - 1;
        if code != 0 && mt_die != 3 {
            mc_fail(5, r, code);
        }
        mc_ev(p, ME_EXIT, 0, 0, 0);
        pws(p, PS_STATE, MCP_DONE);
        mc_sched(p);
        mc_me = 0;
    }
    flush();
    return 0;
}

// xn_supervise's wait4(-1, WNOHANG): a role whose participant ended (its
// pid, its status in xo_wstat: SIGKILL when it died, else its code << 8),
// 0 while every role runs, ECHILD once each was reported. Past GO, every
// role still running asleep on a futex with nothing in flight is a lost
// wake (check 9): only a timeout would move the topology on.
@trusted("mc harness: the supervisor's wait4 over the participants' states") fn mch_wait4(pid: u64, opt: u64) -> u64 {
    let n = mch_np();
    let left = 0;
    let asleep = 0;
    let q = 1;
    while q < n && q < 16 fuel 16 {
        if mt_seen[q] == 0 {
            if mc_alive(q) == 0 {
                // the reaped exit orders the role's steps before the
                // supervisor's next (its vector clock joins), as wait4 does
                mc_join(mc_me - 1, MC_PB0 + q * MC_PBW + PS_VC);
                mt_seen[q] = 1;
                if pw(q, PS_STATE) == MCP_DEAD {
                    xo_wstat = 9;
                } else {
                    let c = load64(mt_hq + 8 * q);
                    if c > 0 {
                        c = c - 1;
                    }
                    xo_wstat = (c & 255) << 8;
                }
                return MT_PID0 + q;
            }
            left = left + 1;
            if pw(q, PS_STATE) == MCP_BLOCKED {
                asleep = asleep + 1;
            }
        }
        q = q + 1;
    }
    if left == 0 {
        return 18446744073709551606;
    }
    // before GO the roles sleep on it while the supervisor polls READY (its
    // next round sets GO and wakes them): not a lost wake
    if asleep == left && load64(xn_sh() + XN_C_GO) != 0 {
        let fl = 0;
        q = 0;
        while q < n && q < 16 fuel 16 {
            if pw(q, PS_BH) != pw(q, PS_BT) {
                fl = 1;
            }
            q = q + 1;
        }
        if fl == 0 {
            q = 1;
            while q < n && q < 16 fuel 16 {
                if mt_seen[q] == 0 {
                    mc_fail(9, q, pw(q, PS_LINE));
                }
                q = q + 1;
            }
        }
    }
    return 0;
}

// ---- setup: the real xn_init, xn_pool and xn_start ----

var mt_spec1: [u8; 16] = "L:0 Z:1";
var mt_spec2: [u8; 16] = "L:0 S:1,2";

@trusted("mc harness: the run root's setup with the real xe_topo code: the table, the shared page, the pool's barrier, the forks (shimmed); then the regions") fn mch_setup() -> u64 {
    let i = 0;
    while i < 16 fuel 16 {
        let c = mt_spec2[i];
        if mt_mode == 't' {
            c = mt_spec1[i];
        }
        if c == 0 {
            break;
        }
        xn_spec_put(i, c);
        i = i + 1;
    }
    if xn_init() != 0 {
        mc_exit_now(96);
    }
    // no pinning: one participant runs at a time
    let r = 0;
    while r < 64 fuel 64 {
        xn_pcpu[r] = XN_CPUMAX;
        r = r + 1;
    }
    if mt_mode != 't' && xn_pool(0, 0, mt_kind) != 0 {
        mc_exit_now(96);
    }
    mt_inp = xo_map(4096, XO_POP);
    mt_res = xo_map(4096, XO_POP);
    mt_hq = xo_map(4096, XO_POP);
    if xn_start() != 0 {
        mc_exit_now(96);
    }
    let sh = xn_sh();
    if mt_mode == 'p' {
        xn_w(XN_C_GO, 1);
    }
    // the control page: STOP, GO, DEAD, N; the counter blocks (READY a
    // synchronization word, the rest counters only their role writes)
    mc_shared(sh, XN_SHB);
    mc_quiet(sh + XN_CB, XN_POOL - XN_CB);
    r = 1;
    while r <= xn_roles() && r < 16 fuel 16 {
        mc_shared(sh + XN_CB + r * XN_CW + XN_W_READY, 8);
        r = r + 1;
    }
    // the command's payload words: block, base, n, kind
    mc_data(sh + XN_POOL + 8, 32);
    if mt_mode != 't' {
        let b = xq_reg(xn_pool_bar());
        mc_shared(b, 4096);
        let k = 0;
        while k < mt_ns && k < 16 fuel 16 {
            mc_quiet(b + XQ_BP + 128 * k + 16, 24);
            k = k + 1;
        }
    }
    mc_data(mt_inp, 8 * mt_n);
    mc_data(mt_res, 128 * mt_ns);
    return 0;
}

@trusted("mc harness") fn mch_np() -> u64 {
    if mt_mode == 't' {
        return 3;
    }
    if mt_mode == 'f' {
        return mt_ns + 2;
    }
    return mt_ns + 1;
}

// ---- the roles ----

@trusted("mc harness: L on the real xe_topo code") fn mt_leader() -> u64 {
    let r = xn_child(1);
    let me = xn_me(1);
    if mt_mode == 't' {
        if mt_die == 2 {
            mc_die();
        }
        xn_stop(me);
        xn_leave(me, 0);
        return 0;
    }
    let blk = 1;
    while blk <= mt_b && blk < 100 fuel 100 {
        let i = 0;
        while i < mt_n && i < 512 fuel 512 {
            mc_hst(mt_inp + 8 * i, wadd(wmul(blk, 1000), i));
            i = i + 1;
        }
        let t = xn_blk_post(me, blk, 0, mt_n);
        if mt_die == 2 && blk == 1 {
            mc_die();
        }
        if t == 0 {
            mc_fail(6, blk, 0);
        } else {
            let w = 0;
            while xn_blk_wait(me, mt_polls) == 0 && w < 100000 fuel 100000 {
                w = w + 1;
            }
            xn_blk_join(t);
        }
        let k = 0;
        while k < mt_ns && k < 16 fuel 16 {
            let v = mc_hld(mt_res + 128 * k);
            if v != wadd(wmul(blk, 10), k) {
                mc_fail(3, k, v);
            }
            k = k + 1;
        }
        blk = blk + 1;
    }
    xn_stop(me);
    if mt_mode == 'p' {
        mc_result(blk);
    }
    xn_leave(me, 0);
    return 0;
}

@trusted("mc harness: shard k on the real xe_topo code") fn mt_shard(k: u64) -> ! {
    let r = xn_child(2 + k);
    let me = xn_me(2);
    return mt_shard1(me, k, xq_btok(xn_pool_bar(), 400));
}

@trusted("mc harness: shard k's blocks on the real xe_topo code (b: its barrier token)") fn mt_shard1(me: XnMe, k: u64, b: XqB) -> ! {
    let got = 0;
    let it = 0;
    while it < 100 fuel 100 {
        it = it + 1;
        let w = 0;
        while xn_epoch_wait(me, mt_polls) == 0 && w < 100000 fuel 100000 {
            w = w + 1;
        }
        let t = xn_epoch_begin(me, 3);
        if t == 0 {
            break;
        }
        let blk = xn_ep_block(t);
        let n = xn_ep_n(t);
        xn_ep_base(t);
        let i = 0;
        while i < n && i < 512 fuel 512 {
            let v = mc_hld(mt_inp + 8 * i);
            if v != wadd(wmul(blk, 1000), i) {
                mc_fail(1, i, v);
            }
            i = i + 1;
        }
        mc_hst(mt_res + 128 * k, wadd(wmul(blk, 10), k));
        let m = xn_phase_a(t, b);
        if m == 0 {
            mc_fail(6, blk, k);
        } else {
            let w2 = 0;
            while xn_phase_wait(m, b, mt_polls) == 0 && w2 < 100000 fuel 100000 {
                w2 = w2 + 1;
            }
            let j = 0;
            while j < mt_ns && j < 16 fuel 16 {
                let v = mc_hld(mt_res + 128 * j);
                if v != wadd(wmul(blk, 10), j) {
                    mc_fail(2, j, v);
                }
                j = j + 1;
            }
            if mt_die == 1 && k == 0 && blk == 1 {
                mc_die();
            }
            xn_epoch_end(m);
        }
        got = got + 1;
    }
    xn_leave(me, 0);
    return 0;
}

@trusted("mc harness: the supervisor on the real xe_topo code") fn mt_super() -> u64 {
    let st = xn_supervise(0);
    let want = 0;
    if mt_die != 0 {
        want = XN_DEAD;
    }
    if st != want {
        mc_fail(4, want, st);
    }
    mc_result(st);
    return 0;
}

@trusted("mc harness: Z (mode t): starts, then leaves once L stopped") fn mt_cold() -> u64 {
    let r = xn_child(2);
    let me = xn_me(4);
    if mt_die == 1 {
        mc_die();
    }
    if mt_die == 3 {
        xn_leave(me, 3);
        return 0;
    }
    xn_leave(me, 0);
    return 0;
}

@trusted("mc harness") fn mch_proc(p: u64) -> u64 {
    if mt_mode != 'p' {
        if p == 0 {
            return mt_super();
        }
        p = p - 1;
    }
    if p == 0 {
        return mt_leader();
    }
    if mt_mode == 't' {
        return mt_cold();
    }
    return mt_shard(p - 1);
}

@trusted("the argv intrinsic: at most 12 bytes of argument 1 into the 16-byte mt_arg; its length") fn mt_argv1() -> u64 {
    return argv(1, mt_arg, 0, 12);
}

fn main() -> u64 {
    if argc() < 2 || mt_argv1() == 0 {
        return 2;
    }
    mt_mode = mt_arg[0];
    if argc() > 64 {
        // xe_mem.tl (linked for xn_child's xm_attach) needs a callers of xm_plan and xm_open
        xm_plan(1, 4096, 64);
        xm_open(0);
    }
    if mt_mode != 'p' && mt_mode != 't' && mt_mode != 'f' {
        return 2;
    }
    mt_ns = mv_argnum(2, 2);
    mt_b = mv_argnum(3, 2);
    mt_n = mv_argnum(4, 2);
    mt_polls = mv_argnum(5, 0);
    mt_kind = mv_argnum(6, 0);
    let pb = mv_argnum(7, 2);
    let runs = mv_argnum(8, 1000000);
    let tout = mv_argnum(9, 0);
    mt_die = mv_argnum(10, 0);
    if mt_ns != 2 || mt_n > 512 || mt_polls > 16 {
        return 2;
    }
    if mt_mode == 'p' {
        mt_die = 0;
    }
    if runs == 0 {
        runs = 1000000;
    }
    mc_set_shard(mv_argnum(18, 0), mv_argnum(19, 1));
    let r = mc_explore(pb, runs, tout, 1);
    if mv_argnum(20, 0) == 1 {
        mc_dump_cov(3);
    }
    return r;
}

@kinds("a test harness: compares the model checker's MCP_ kinds as numbers");
