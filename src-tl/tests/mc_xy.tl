// mc_xy: xe's sharded parallel kernel (src-tl/xe/xe_par.tl over the pool
// of src-tl/xe/xe_pool.tl and the kernel's seen table in src-tl/xe/
// xe_kern.tl, all three run instrumented by tests/conc/inst.pl) under the
// model checker (src-tl/tests/mc.tl). tests/conc/xy.files applies two
// shims to xe_par.tl's copy: xy_open forks no workers and pins nothing
// (the checker forks the participants: participant 0 is the leader L, the
// caller of the block, participant s runs xy_worker(s) as a worker the pool
// forked would), and its mappings are made without prefaulting (the
// checker maps them afresh every run).
//
//   mc_xy blk NP P W MUT PB RUNS TOUT NB   NB (1 or 2) blocks of three
//       transfers on P shards of a pool of NP processes (P <= NP: shards
//       past P only take the round and rest), world W, mutant MUT
//       (xy_k_mut), then the pool's stop round. A flagged block is run
//       again with xe_ser_block by L (the caller's fallback) before the
//       next. L checks, past each xe_par_block:
//         check 1  it returned 0 and the serial run (xe_ser_block over
//                  the blocks in turn from the same state, run once before
//                  the exploration) flagged nothing, or it returned 1 + j
//                  and the serial run's first failure is j too
//         check 2  returned 0: the result cells, the digest words and the
//                  state (balances, misc words, the block's ring slots,
//                  every hash's seen value: the seen table compared
//                  logically) equal the serial run's
//         check 3  returned 1 + j: the state equals the state before
//                  (logically and cell for cell)
//         check 4  every debit/credit cell of the world is zero again
//         check 5  after a flag, L's fallback leaves the serial run's state
//       and folds the return value, the result cells, the digest words, the
//       state and the seen table's cells around every hash's home (its
//       physical layout) into the run's result: two schedules that end
//       with a different one are nondet. Every data word of the state, the
//       arenas, the debit/credit cells, the write-set slices, the result
//       cells and the block's records is race-checked (mc_data_sc: data
//       accesses are no scheduling points; the pool's control page is the
//       only synchronization), every control word has one writer, and with
//       TOUT 0 no futex wait times out.
//
// Worlds (accounts A 0, B 1, C 2, D 3, the fee manager 4; transfers in
// token 2, fees in token 0; ring slots from the pointer: E0, E1, empty,
// both expired with seen cells; X1 and X2 two live hashes in far ring
// slots, so the seen run from E0's home crosses shard 1's range start on
// two shards):
//   0  A->B 100 (a fresh hash homed at shard 1's start on two shards);
//      B->A 50 with hash E0 (evicted at 0, inserted again at 1); A->C 70
//      (homed just short of shard 1's end on three). With margin 48 the
//      eviction of E0 (two shards) and of E1 (three) and the insert of E0
//      (two) and of the third hash (three) are deferred to L.
//   1  A->C 100; B->A all of B's balance (serially TIP-1060's sender
//      becoming zero: the kernel's slow path; xe_par flags it); A->B 70
//   2  A->B 100; B->A 50; A->D 70 (D holds nothing of token 2: serially
//      the recipient going from zero: the slow path; xe_par flags it)
// The second block (every world): B->A 10, A->B 20, C->A 30, fresh hashes
// (one homed in each shard's range), the first ring slot E2 expired.

const MZ_N = 3;
const MZ_NA = 5;                  // accounts 0..4, the fee manager 4
const MZ_FM = 4;
const MZ_PTR = 2999700;
const MZ_NOW = 1800000000;
const MZ_BF = 10000000000;
const MZ_MAXF = 20000000000;
const MZ_GL = 100000;
const MZ_NR = 6;                  // records: block 1 at 0..2, block 2 at 3..5
const MZ_NH = 12;                 // hashes: block 1's 3, E0, E1, X1, X2, spare, block 2's 3, E2

var mz_np: u64;
var mz_p: u64;
var mz_w: u64;
var mz_mut: u64;
var mz_m: u64;
var mz_slab: u64;
var mz_refs: u64;
var mz_res: u64;
var mz_nb: u64;
var mz_dg: [u8; 32];
var mz_fdg: [u8; 32];
var mz_h: [u8; 384];              // hash q: bytes 32 q .. 32 q + 31
var mz_home: [u64; 12];
var mz_arg: [u8; 16];
// the expectations main computes before the exploration
var mz_s_rv: [u64; 2];            // block b: the serial run's first failure + 1, 0 none
var mz_s_res: [u64; 6];           // block b's result cells at 3 b
var mz_s_dg: [u8; 64];            // block b's digest words at 32 b
var mz_s_lg: [u64; 2];            // the serial state's logical digest after block b
var mz_i_lg: u64;                 // the state's before the block
var mz_i_cg: u64;                 // its seen cells around the homes

@trusted("mc harness") fn mz_mix(h: u64, v: u64) -> u64 {
    return xy_mix(wadd(xy_mix(h), v));
}

// Hash q's four words (its first word places its home).
@trusted("mc harness") fn mz_mkhash(q: u64, home: u64) -> u64 {
    if q >= MZ_NH {
        exit(96);
    }
    mz_home[q] = home;
    let a = bufaddr(mz_h) + 32 * q;
    store64(a, ((wadd(q, 1) * 40503) << 45) | (home << 22) | (wadd(q, 7) * 977));
    store64(a + 8, xy_mix(q + 11));
    store64(a + 16, xy_mix(q + 23));
    store64(a + 24, xy_mix(q + 37));
    return 0;
}

@trusted("mc harness: hash q's 32 bytes to a") fn mz_puth(a: u64, q: u64) -> u64 {
    if q >= MZ_NH {
        exit(96);
    }
    let b = bufaddr(mz_h) + 32 * q;
    store64(a, load64(b));
    store64(a + 8, load64(b + 8));
    store64(a + 16, load64(b + 16));
    store64(a + 24, load64(b + 24));
    return 0;
}

@trusted("mc harness: the address of hash q's words in mz_h") fn mz_ha(q: u64) -> u64 {
    if q >= MZ_NH {
        exit(96);
    }
    return bufaddr(mz_h) + 32 * q;
}

// Calldata tokens of transfer(to, amount) (tests/xe_par.tl's xpt_tokens).
@trusted("mc harness") fn mz_tokens(lo: u64, hi: u64) -> u64 {
    let nz = 0;
    let x = lo;
    let i = 0;
    while i < 8 fuel 8 {
        if (x & 255) != 0 && nz < 16 {
            nz = nz + 1;
        }
        x = x >> 8;
        i = i + 1;
    }
    let y = hi;
    let k = 0;
    while k < 8 fuel 8 {
        if (y & 255) != 0 && nz < 16 {
            nz = nz + 1;
        }
        y = y >> 8;
        k = k + 1;
    }
    return 16 + 12 + 80 + (32 - nz) + 4 * nz;
}

@trusted("mc harness: the world's balance (tok, a) in state m (raw: before any participant runs)") fn mz_setbal(m: u64, tok: u64, a: u64, lo: u64) -> u64 {
    let b = m + XE_COLB * tok + 16 * a;
    store64(b, lo);
    store64(b + 8, 0);
    return 0;
}

// Transfer j of the block: s -> t, amount lo of token 2, hash q.
@trusted("mc harness: record j of the slab at sl (MZ_NR records of XR_SZ bytes)") fn mz_rec(sl: u64, j: u64, s: u64, t: u64, lo: u64, q: u64) -> u64 {
    if j >= MZ_NR {
        exit(96);
    }
    let r = sl + XR_SZ * j;
    let w = 0;
    while w < 32 fuel 32 {
        store64(r + 8 * w, 0);
        w = w + 1;
    }
    xr_set_idx(r, s, t);
    xr_set_colf(r, 2, 0, XE_XF_WANT | (XR_K_TRANSFER << XR_K_SHIFT));
    store64(r + XR_AMT, lo);
    store64(r + XR_AMT + 8, 0);
    store64(r + XR_GAS, MZ_GL);
    store64(r + XR_MAXFEE, MZ_MAXF);
    store64(r + XR_PRIO, MZ_MAXF);
    store64(r + XR_VB, MZ_NOW + 10 + (j % MZ_N));
    xr_set_len(r, 0, 34000 + 4 * (mz_tokens(lo, 0) & 255));
    mz_puth(r + XR_REPLAY, q);
    return 0;
}

// World w in the fresh state m (zero), the block's records at sl, refs at rf.
@trusted("mc harness: builds world w in a fresh XE_BYTES state m, MZ_N records at sl and their refs at rf") fn mz_world(m: u64, sl: u64, rf: u64, w: u64) -> u64 {
    let mi = m + XE_MISC;
    store64(mi + XM_PTR, MZ_PTR);
    store64(mi + XM_NOW, MZ_NOW);
    store64(mi + XM_FM, MZ_FM);
    store64(mi + XM_PARTS, 7);
    store64(mi + XM_BASEFEE, MZ_BF);
    store64(mi + XM_GASLIM, 30000000);
    store64(mi + XM_CFG, XC_PLAIN | XC_FEE);
    store64(mi + XM_CFG + 8, XC_PLAIN | XC_FEE);
    store64(mi + XM_CFG + 16, XC_PLAIN);
    store64(mi + XM_CFG + 24, 0);
    store8(m + XE_FLG + MZ_FM, XF_SLOW);
    let a = 0;
    while a < MZ_NA fuel MZ_NA {
        mz_setbal(m, 0, a, 100000000000000000);
        if a != 3 && a != MZ_FM {
            mz_setbal(m, 2, a, 1000);
        }
        a = a + 1;
    }
    // hashes: 0..2 the block's, 3 E0, 4 E1, 5 X1, 6 X2
    mz_mkhash(0, 4194304);
    mz_mkhash(1, 4194302);
    mz_mkhash(2, 5592404);
    mz_mkhash(3, 4194302);
    mz_mkhash(4, 2796200);
    mz_mkhash(5, 4194302);
    mz_mkhash(6, 4194304);
    mz_mkhash(7, 1000);
    mz_mkhash(8, 2000);
    mz_mkhash(9, 4194305);
    mz_mkhash(10, 6000000);
    mz_mkhash(11, 3000);
    // the block's hash 1 is E0 again in world 0; its own otherwise
    let h1 = 7;
    if w == 0 {
        h1 = 3;
    }
    // ring slots: E0, E1 at the pointer (expired), X1, X2 far (live)
    let e0 = m + XE_RING + 32 * MZ_PTR;
    mz_puth(e0, 3);
    xe_seen_put(m, e0, MZ_PTR, MZ_NOW - 100);
    let e1 = m + XE_RING + 32 * (MZ_PTR + 1);
    mz_puth(e1, 4);
    xe_seen_put(m, e1, MZ_PTR + 1, MZ_NOW - 50);
    let x1 = m + XE_RING + 32 * 1000;
    mz_puth(x1, 5);
    xe_seen_put(m, x1, 1000, MZ_NOW + 1000);
    let x2 = m + XE_RING + 32 * 1001;
    mz_puth(x2, 6);
    xe_seen_put(m, x2, 1001, MZ_NOW + 1000);
    let e2 = m + XE_RING + 32 * (MZ_PTR + 3);
    mz_puth(e2, 11);
    xe_seen_put(m, e2, MZ_PTR + 3, MZ_NOW - 10);
    mz_rec(sl, 3, 1, 0, 10, 8);
    mz_rec(sl, 4, 0, 1, 20, 9);
    mz_rec(sl, 5, 2, 0, 30, 10);
    if w == 1 {
        mz_rec(sl, 0, 0, 2, 100, 0);
        mz_rec(sl, 1, 1, 0, 1000, h1);
        mz_rec(sl, 2, 0, 1, 70, 2);
    } else if w == 2 {
        mz_rec(sl, 0, 0, 1, 100, 0);
        mz_rec(sl, 1, 1, 0, 50, h1);
        mz_rec(sl, 2, 0, 3, 70, 2);
    } else {
        mz_rec(sl, 0, 0, 1, 100, 0);
        mz_rec(sl, 1, 1, 0, 50, h1);
        mz_rec(sl, 2, 0, 2, 70, 2);
    }
    let j = 0;
    while j < MZ_NR fuel MZ_NR {
        store8(rf + 4 * j + 4 * (j / MZ_N), j);
        store8(rf + 4 * j + 1, 0);
        store8(rf + 4 * j + 2, 0);
        store8(rf + 4 * j + 3, 0);
        j = j + 1;
    }
    return 0;
}

// The state's logical digest: every balance of the world, the misc words,
// the block's ring slots and every hash's seen value (through the kernel's
// query; the harness's loads are race-checked in a run).
@trusted("mc harness: reads the XE_BYTES state m") fn mz_lgest(m: u64) -> u64 {
    let h = 0;
    let a = 0;
    while a < MZ_NA fuel MZ_NA {
        let tok = 0;
        while tok < XE_NTOK fuel XE_NTOK {
            h = mz_mix(h, mc_hld(m + XE_COLB * tok + 16 * a));
            h = mz_mix(h, mc_hld(m + XE_COLB * tok + 16 * a + 8));
            tok = tok + 1;
        }
        a = a + 1;
    }
    let w = 0;
    while w < 64 fuel 64 {
        h = mz_mix(h, mc_hld(m + XE_MISC + 8 * w));
        w = w + 1;
    }
    let j = 0;
    while j < MZ_NR fuel MZ_NR {
        let rp = m + XE_RING + 32 * (MZ_PTR + j);
        let q = 0;
        while q < 4 fuel 4 {
            h = mz_mix(h, mc_hld(rp + 8 * q));
            q = q + 1;
        }
        j = j + 1;
    }
    let k = 0;
    while k < MZ_NH fuel MZ_NH {
        h = mz_mix(h, xe_seen_val(m, mz_ha(k)));
        k = k + 1;
    }
    return h;
}

// The seen table's cells around every hash's home (the physical layout).
@trusted("mc harness: reads the XE_BYTES state m") fn mz_cgest(m: u64) -> u64 {
    let h = 0;
    let k = 0;
    while k < MZ_NH fuel MZ_NH {
        let c = mz_home[k] - 4;
        while c < mz_home[k] + 12 fuel 16 {
            h = mz_mix(h, xe_seen_slot(m, c & XE_SMASK));
            c = c + 1;
        }
        k = k + 1;
    }
    return h;
}

@trusted("mc harness: maps the run's shared regions and builds the world") fn mz_maps() -> u64 {
    mz_m = xo_map(XE_BYTES, XO_NOTHP);
    mz_slab = xo_map(MZ_NR * XR_SZ, XO_POP);
    mz_refs = xo_map(4096, XO_POP);
    mz_res = xo_map(4096, XO_POP);
    mz_world(mz_m, mz_slab, mz_refs, mz_w);
    return 0;
}

@trusted("mc harness: the run root's setup: the world with the real kernel, the pool opened (no fork: tests/conc/xy.files), the regions") fn mch_setup() -> u64 {
    mc_data_sc(1);
    mz_maps();
    xy_k_mut = mz_mut;
    xy_k_marg = 48;
    xy_k_mode = 0;
    xy_k_nacct = MZ_NA;
    if xy_open(mz_m, mz_np, 0) != 0 {
        exit(96);
    }
    // tests/conc/xy.files' shim took: xy_open forked no worker (the
    // checker forks the participants)
    let w = 1;
    while w < mz_np && w < XH_PMAX fuel XH_PMAX {
        if xh_pids[w] != 0 {
            exit(95);
        }
        w = w + 1;
    }
    mc_shared(xh_ctl, XH_CTLB);
    mc_quiet(xh_ctl + XH_C_LWAIT, 8);
    let s = 0;
    while s < mz_np && s < XH_PMAX fuel XH_PMAX {
        mc_quiet(xh_ctl + xh_line(s) + XH_S_PID, 16);
        s = s + 1;
    }
    mc_data(mz_m, XE_BYTES);
    mc_data(xy_reg, mz_np * XY_ARB);
    mc_data(xy_dc, XY_DCB);
    mc_data(xy_wsr, mz_np * XY_SLB);
    mc_data(mz_slab, MZ_NR * XR_SZ);
    mc_data(mz_refs, 4096);
    mc_data(mz_res, 4096);
    return 0;
}

@trusted("mc harness") fn mch_np() -> u64 {
    return mz_np;
}

@trusted("mc harness: digest word k of the parallel run (k < 4)") fn mz_dgw(k: u64) -> u64 {
    return load64(bufaddr(mz_dg) + 8 * (k & 3));
}

@trusted("mc harness: digest word k of the serial run (k < 8: block k / 4)") fn mz_sdgw(k: u64) -> u64 {
    return load64(bufaddr(mz_s_dg) + 8 * (k & 7));
}

// Every debit/credit cell of the world zero (check 4).
@trusted("mc harness: reads the debit/credit cells of the world's accounts") fn mz_dczero() -> u64 {
    let a = 0;
    while a < MZ_NA fuel MZ_NA {
        let t = 0;
        while t < XE_NTOK fuel XE_NTOK {
            let cp = xy_dc + XY_DCOL * t + 32 * a;
            let q = 0;
            while q < 4 fuel 4 {
                if mc_hld(cp + 8 * q) != 0 {
                    mc_fail(4, a, t);
                }
                q = q + 1;
            }
            t = t + 1;
        }
        a = a + 1;
    }
    return 0;
}

// Block b (refs at 16 b, result cells at 64 b) on the real xe_par code and
// the checks; its part of the run's result.
@trusted("mc harness: the leader's block b") fn mz_block(b: u64, h0: u64) -> u64 {
    if b >= 2 {
        exit(96);
    }
    let m = mz_m;
    let refs = mz_refs + 16 * b;
    let res = mz_res + 64 * b;
    let pl = mz_lgest(m);
    let pc = mz_cgest(m);
    let rv = xy_par(mz_slab, MZ_NR, refs, MZ_N, res, 0, bufaddr(mz_dg), mz_p);
    if rv != mz_s_rv[b] {
        mc_fail(1, 10 * b + rv, mz_s_rv[b]);
    }
    let lg = mz_lgest(m);
    let cg = mz_cgest(m);
    let h = mz_mix(h0, rv);
    h = mz_mix(h, lg);
    h = mz_mix(h, cg);
    if rv == 0 {
        let j = 0;
        while j < MZ_N fuel MZ_N {
            let c = mc_hld(res + XE_RES * j);
            if c != mz_s_res[3 * b + j] {
                mc_fail(2, 10 * b + j, c);
            }
            h = mz_mix(h, c);
            j = j + 1;
        }
        let k = 0;
        while k < 3 fuel 3 {
            if mz_dgw(k) != mz_sdgw(4 * b + k) {
                mc_fail(2, 10 * b + 5 + k, mz_dgw(k));
            }
            k = k + 1;
        }
        if lg != mz_s_lg[b] {
            mc_fail(2, 20 + b, lg);
        }
    } else if lg != pl || cg != pc {
        mc_fail(3, b, lg);
    }
    let k2 = 0;
    while k2 < 4 fuel 4 {
        h = mz_mix(h, mz_dgw(k2));
        k2 = k2 + 1;
    }
    mz_dczero();
    if rv != 0 {
        // the caller's fallback: the block on the serial kernel
        xe_ser_block(mz_slab, MZ_NR, refs, MZ_N, res, 0, bufaddr(mz_fdg));
        let fl = mz_lgest(m);
        if fl != mz_s_lg[b] {
            mc_fail(5, b, fl);
        }
        h = mz_mix(h, mz_cgest(m));
    }
    return h;
}

@trusted("mc harness: the leader: the blocks on the real xe_par code, the checks, the stop round") fn mz_lead() -> u64 {
    xh_wr(xh_line(0) + XH_S_PID, xo_getpid());
    let h = 0;
    let b = 0;
    while b < mz_nb && b < 2 fuel 2 {
        h = mz_block(b, h);
        b = b + 1;
    }
    mc_result(h);
    xy_close();
    return 0;
}

@trusted("mc harness: worker s: made a shard as xh_child makes one, then the real xy_worker") fn mz_work(s: u64) -> u64 {
    if s == 0 || s >= XH_PMAX {
        exit(96);
    }
    xh_me = s;
    xh_wr(xh_line(s) + XH_S_PID, xo_getpid());
    return xy_worker(s);
}

@trusted("mc harness") fn mch_proc(p: u64) -> u64 {
    if p == 0 {
        return mz_lead();
    }
    return mz_work(p);
}

// The serial runs and the states before and after them, once, before the
// exploration (no participant: every hook is a raw access).
@trusted("mc harness: maps a state, a slab and result cells of its own and runs xe_ser_block over them, block after block") fn mz_expect() -> u64 {
    mz_maps();
    mz_i_lg = mz_lgest(mz_m);
    mz_i_cg = mz_cgest(mz_m);
    xy_m = mz_m;
    xy_pv = xo_map(XY_PVB, XO_PRIV);
    let b = 0;
    while b < 2 fuel 2 {
        mz_s_rv[b] = xe_ser_block(mz_slab, MZ_NR, mz_refs + 16 * b, MZ_N, mz_res + 64 * b, 0, bufaddr(mz_s_dg) + 32 * b);
        let j = 0;
        while j < MZ_N fuel MZ_N {
            mz_s_res[3 * b + j] = load64(mz_res + 64 * b + XE_RES * j);
            j = j + 1;
        }
        mz_s_lg[b] = mz_lgest(mz_m);
        b = b + 1;
    }
    xy_m = 0;
    return 0;
}

@trusted("the argv intrinsic: at most 12 bytes of argument 1 into the 16-byte mz_arg; its length") fn mz_argv1() -> u64 {
    return argv(1, mz_arg, 0, 12);
}

fn main() -> u64 {
    if argc() < 2 || mz_argv1() == 0 || mz_arg[0] != 'b' {
        return 2;
    }
    mz_np = mv_argnum(2, 3);
    mz_p = mv_argnum(3, 2);
    mz_w = mv_argnum(4, 0);
    mz_mut = mv_argnum(5, 0);
    let pb = mv_argnum(6, 1);
    let runs = mv_argnum(7, 1000000);
    let tout = mv_argnum(8, 0);
    mz_nb = mv_argnum(9, 1);
    if mz_nb == 0 {
        mz_nb = 1;
    }
    if mz_nb > 2 || mz_np == 0 || mz_np > MC_MAXP || mz_p == 0 || mz_p > mz_np || mz_w > 2 {
        return 2;
    }
    if runs == 0 {
        runs = 1000000;
    }
    mz_expect();
    if mv_argnum(10, 0) == 1 {
        let k = 0;
        while k < 6 fuel 6 {
            put_num(mz_s_res[k]); put(' ');
            k = k + 1;
        }
        put_num(mz_s_rv[0]); put(' '); put_num(mz_s_rv[1]); put(10);
        flush();
    }
    mc_set_shard(mv_argnum(18, 0), mv_argnum(19, 1));
    let r = mc_explore(pb, runs, tout, 1);
    if mv_argnum(20, 0) == 1 {
        mc_dump_cov(4);
    }
    return r;
}
