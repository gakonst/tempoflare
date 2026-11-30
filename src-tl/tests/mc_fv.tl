// mc_fv: the xe fills' forked reader (src-tl/node/state_disk3_xe.tl, "fills
// fed by a forked reader (fv)") under the model checker (src-tl/tests/mc.tl).
// tests/conc/fv.files keeps only the real d3_fv_open, d3_fv_post,
// d3_fv_take, d3_fv_stop, d3_fv_sync, d3_fv_serve, d3_fv_loop and their
// ring accessors (d3e_fvcp, d3e_fvap, d3e_fvq_at) of that file, at their own
// lines, with pf_r64 / pf_w64 written as the loads and stores they are; the
// stubs below stand for what those call (the reader's per-key read, L's
// per-answer insert, the owner checks, the shared mappings).
//
//   mc_fv N MID PB RUNS TOUT   L posts N kids (1..N, one d3_fv_post each;
//       MID 1: a d3_fv_take after each post), then d3_fv_sync until every
//       request is answered, d3_fv_take, d3_fv_stop; the reader runs
//       d3_fv_loop. Checks: every answer L takes holds its kid and value in
//       order (1), L took N (2), the reader answered N before it returned
//       (3); the request ring and the answers are data (races), the control
//       words have one writer each, and with TOUT 0 no futex wait times out,
//       so a lost wake deadlocks.

unit R3Close;                  // store/r3.tl's (state_disk3_xe.tl's kept vars name it; r3.tl is not linked)
var mf_n: u64;
var mf_mid: u64;
var mf_taken: u64;
var mf_kb: [u8; 8];

// ---- stubs for what the kept functions call ----

@trusted("mc harness: v3t_shm's stand-in: mmap(NULL, n, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS | MAP_NORESERVE), shared with the participants forked after it; halts when it fails") @span(return, n) fn v3t_shm(n: u64) -> u64 {
    let p = syscall6(9, 0, n, 3, 16417, 18446744073709551615, 0);
    if p > 18446744073709547520 {
        exit(96);
    }
    return p;
}

@trusted("mc harness: store/mpt.tl's mpt_sl: base + off, off and k checked against n") @span(base, n, return, k) fn mpt_sl(base: u64, n: u64, off: u64, k: u64) -> u64 {
    if off > n || k > n - off {
        exit(96);
    }
    return base + off;
}

@trusted("mc harness: store/pages.tl's pf_r32 over the harness's own 8-byte kid buffer") @span(p, n) fn pf_r32(p: u64, n: u64, i: u64) -> u64 {
    if i + 4 > n || n > 8 {
        exit(96);
    }
    return load64(p + i) & 4294967295;
}

@trusted("mc harness: the owner checks pass (L is participant 0 by construction)") fn d3e_owner(site: u64) -> u64 {
    return 0;
}

@trusted("mc harness: d3e_bad, a call outside the seam: a failed check") fn d3e_bad(site: u64) -> u64 {
    mc_fail(9, site, 0);
    return 0;
}

@trusted("mc harness: the reader does not own the table") fn v3t_isown() -> u64 {
    return 0;
}

@trusted("mc harness: v3t_rd_nap (nanosleep 20 us): a yield") fn v3t_rd_nap() -> u64 {
    return mc_yield(0);
}

// The reader's answer for kid into e (the real one reads the key's committed
// value): its kid and a value derived from it, each a data word.
@trusted("mc harness: d3e_fv_answer's stand-in: two words of the answer") fn d3e_fv_answer(kid: u64, e: u64) -> u64 {
    mc_hst(e, kid);
    mc_hst(e + 96, wadd(wmul(kid, 7), 1));
    return 1;
}

// L's insert of the answer at e (the real one probes and fills the table):
// the answers come in the order posted (check 1).
@trusted("mc harness: d3e_fv_take1's stand-in: the answer's two words checked") fn d3e_fv_take1(o: u64, e: u64) -> u64 {
    let kid = mc_hld(e);
    let v = mc_hld(e + 96);
    let want = wadd(d3e_fvt, 1);
    if kid != want || v != wadd(wmul(want, 7), 1) {
        mc_fail(1, want, kid);
    }
    mf_taken = wadd(mf_taken, 1);
    return 1;
}

// ---- the harness ----

@trusted("mc harness: the run root's setup with the real d3_fv_open") fn mch_setup() -> u64 {
    d3_fv_open();
    mc_shared(d3e_fvc, 4096);
    mc_data(d3e_fvq, 8 * D3E_FVN);
    mc_data(d3e_fva, 8 * D3E_FVE);
    return 0;
}

@trusted("mc harness") fn mch_np() -> u64 {
    return 2;
}

@trusted("mc harness: L posts, syncs, takes and stops, on the real code") fn mf_l() -> u64 {
    let k = 1;
    while k <= mf_n && k < 64 fuel 64 {
        store64(bufaddr(mf_kb), k);
        let t = 0;
        while d3_fv_post(bufaddr(mf_kb), 4) == 0 && t < 1000 fuel 1000 {
            // the ring full of answers not taken (a small D3E_FVN): take some
            d3_fv_sync(1);
            d3_fv_take();
            t = t + 1;
        }
        if mf_mid == 1 {
            d3_fv_take();
        }
        k = k + 1;
    }
    let s = 0;
    while d3_fv_sync(4) == 0 && s < 100000 fuel 100000 {
        s = s + 1;
    }
    d3_fv_take();
    if mf_taken != mf_n {
        mc_fail(2, mf_n, mf_taken);
    }
    d3_fv_stop();
    mc_result(mf_taken);
    return 0;
}

@trusted("mc harness: the forked reader, on the real d3_fv_loop") fn mf_r() -> u64 {
    d3e_fvr = 1;
    d3_fv_loop();
    if d3e_n_fvserve != mf_n {
        mc_fail(3, mf_n, d3e_n_fvserve);
    }
    return 0;
}

@trusted("mc harness") fn mch_proc(p: u64) -> u64 {
    if p == 0 {
        return mf_l();
    }
    return mf_r();
}

fn main() -> u64 {
    mf_n = mv_argnum(1, 3);
    mf_mid = mv_argnum(2, 0);
    let pb = mv_argnum(3, 2);
    let runs = mv_argnum(4, 1000000);
    let tout = mv_argnum(5, 0);
    if mf_n == 0 || mf_n > 8 {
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
