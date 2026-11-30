// mc_d3x: disk3's stager and r3's restart under it (src-tl/node/
// state_disk3_stx.tl: d3x_child, d3x_r3_fork, d3x_r3_settle, d3x_mwait,
// d3x_mnote, d3x_adopt_pre, d3x_r3_request, d3x_publish, d3x_drain;
// store/v2_merge.tl: v2m_start, v2m_poll, v2m_after and the
// job's session), the real functions at their
// own lines (tests/conc/d3x.files), under the model checker
// (src-tl/tests/mc.tl). Three participants:
//
//   p0  the validator L: publishes NE entries (d3x_publish), and before the
//       entries RQ names (bit e: before entry e, e < NE) a
//       restart as state_disk3_r3.tl d3s_xrestart makes it (r3's control
//       page reset, its own reader slots handed in R3_C_SLOT, then
//       d3x_r3_request), after a d3x_drain when DR is 1 (a restart at a
//       close, the stager idle); then d3x_drain.
//   p1  the stager S: d3x_child's loop as it is; d3x_apply is the model
//       below (d3x_adopt_pre, STARTED, a layer finalized, v2m_after,
//       d3x_mnote, DONE), so a merge is forked after every K layers
//       (TL_D3_MERGE_K).
//   p2  the merge child M: v2m_fork hands it the fork's free list, layers
//       and generation (what the child's copy-on-write image holds); it
//       writes its pages, flips the superblock and exits (EXIT, which
//       v2wd_wait reads as its wait status).
//
// The store is a model: the superblock (generation, first page, pages),
// the pages (data: race-checked) and a free list that is the next free
// page, which only an adoption (or an in-line merge) moves on. Checks:
//   1  a flip from a base the superblock no longer holds (two merges from
//      one base generation)
//   2  an adoption whose superblock is not the one its merge flipped
//   3  a page the adopted superblock names does not hold its merge's write
//   4  v2m_after failed
//   5  a reader slot released twice (d3x_r3_fork, the validator's hand-off)
//   6  a merge killed
//   7  the stager dead (d3x_check)
//   8  the restart was not answered
//   9  a merge in line beside a merge in flight
//  10  the new workers forked over a store with a layer left, a merge in
//      flight, a superblock not adopted, or an entry not merged
//  11  entries not all finalized at the end
//  12  past the model's pages
//  13  r3's control page written past worker 0
//  14  P is not every entry the stager had taken (DR 1: all of them)
//  6xx v2_halt, 7xx d3x_fail, 8xx d3x_rc
//
// The stager's timings and logs (d3x_mnote's counters on the control page
// and its "X" lines, d3x_sline, the clock) are stubs below; d3x_mnote's
// tracking of the merge child it watches (d3x_mpid, d3x_mz) is real, and
// d3x_mwatch, its /proc read, is modelled as a look at the child's EXIT.
// Not modelled: the shared index (d3x_sx_pub, TL_V2_SHX: the validator's
// view advance, which no participant here makes), the merge read-ahead
// warmer (d3xw_after: none is forked, so d3xw_reap finds none), and
// TL_D3X_SETTLE=stream (d3x_stream 0: every restart settles by merging).
//
// CF 0 is the simulated device (every merge in-line), CF 1 a real file
// (merges forked). With TOUT 0 no futex wait times out: the stager's and
// the restart's waits are woken or the run deadlocks; the stager loop and
// d3x_r3_request lean on their 100 ms and 1 ms naps (docs: tests/conc/cases).

const V2WD_RUN = 18446744073709551615;
const V2L_LCAP = 4096;
const R3_C_SLOT = 728;
const R3_SHB = 1795192832;
const MD_SBGEN = 0;
const MD_SBLO = 8;
const MD_SBN = 16;
const MD_START = 64;
const MD_PK = 72;
const MD_PFL = 80;
const MD_PGEN = 88;
const MD_EXIT = 128;
const MD_PG = 1024;
const MD_NPG = 64;
const MD_VSLOT = 3;

var v3p_slot: [u64; 16];
var r3_pid: [u64; 16];
var d3s_xcan: u64;
var v2_gen: u64;
var v2_npf: u64;
var v2g_jx: u64;
var v2g_on: u64;
var v2w_size: u64;

var md_st: u64;                     // the store model's page (shared)
var md_r3c: u64;                    // r3's control page (its first worker's words)
var md_ne: u64;
var md_rq: u64;
var md_dr: u64;                     // 1: the validator drains before each restart
var md_k: u64;
var md_cf: u64;
var md_nr: u64;                     // restarts asked
var md_fc: u64;                     // finalized layers (the stager's)
var md_fl: u64;                     // the free list: the next free page
var md_flfork: u64;                 // at the last fork
var md_nfork: u64;                  // merges forked
var md_merged: u64;                 // layers in the pages adopted
var md_napplied: u64;               // entries finalized
var md_nr3: u64;                    // restarts forked
var md_rel: u64;                    // reader slots released (bits)
var md_nslot: u64;
var md_root: [u8; 32];

@trusted("mc harness: a merge's page write tag") fn md_tag(g: u64, i: u64) -> u64 {
    return wadd(wmul(g, 1000), i + 1);
}

// A merge of k layers at pages fl.. from base generation g: its pages,
// then the flip (the superblock names them, generation g + 1).
@trusted("mc harness: a merge's writes over the model's page") fn md_write(fl: u64, k: u64, g: u64) -> u64 {
    let sg = mc_hld(md_st + MD_SBGEN);
    if sg != g {
        mc_fail(1, g, sg);
    }
    let i = 0;
    while i < k && i < 16 fuel 16 {
        if fl + i >= MD_NPG {
            mc_fail(12, fl, k);
        }
        mc_hst(md_st + MD_PG + 8 * (fl + i), md_tag(g + 1, i));
        i = i + 1;
    }
    mc_hst(md_st + MD_SBLO, fl);
    mc_hst(md_st + MD_SBN, k);
    mc_hst(md_st + MD_SBGEN, g + 1);
    return 0;
}

// ---- the store, as the stager's real code calls it ----

@trusted("mc harness: model") fn v2l_fcount() -> u64 { return md_fc; }
@trusted("mc harness: model") fn v2l_count() -> u64 { return md_fc; }
@trusted("mc harness: model") fn v2wd_can_fork() -> u64 { return md_cf; }
@trusted("mc harness: model") fn v2w_kk() -> u64 { return md_k; }
@trusted("mc harness: model") fn v2l_bytes() -> u64 { return 0; }
@trusted("mc harness: model") fn v2w_bud() -> u64 { return 1099511627776; }
@trusted("mc harness: model") fn v2w_live() -> u64 { return 0; }
@trusted("mc harness: model") fn v2m_init() -> u64 { return 0; }
@trusted("mc harness: model") fn v2r_ah_wait() -> u64 { return 0; }
@trusted("mc harness: model") fn v2m_tt_clean() -> u64 { return 0; }
@trusted("mc harness: model") fn v2g_adopt() -> u64 { return 0; }
@trusted("mc harness: model") fn v2_halt(code: u64) -> ! { mc_fail(600 + code % 100, code, 0); mc_exit_now(96); return 0; }
@trusted("mc harness: model") fn v2wd_kill(pid: u64) -> u64 { mc_fail(6, pid, 0); return 0; }

// Every layer merged in-line (the simulated device; the bug's in-line merge
// on a real file).
@trusted("mc harness: model of store/v2_merge.tl v2m_merge") fn v2m_merge() -> u64 {
    if md_fc == 0 {
        return 0;
    }
    md_write(md_fl, md_fc, v2_gen);
    if v2m_busy == 1 {
        mc_fail(9, md_nfork, md_fc);
    }
    v2_gen = v2_gen + 1;
    md_fl = md_fl + md_fc;
    md_merged = md_merged + md_fc;
    md_fc = 0;
    return 0;
}

// The fork: the child's image holds the free list, the layers and the
// generation (v2m_start set v2m_kfork and v2m_gfork).
@trusted("mc harness: model of store/v2_merge.tl v2m_fork: the merge child M is participant 2") fn v2m_fork() -> MjLive {
    let n = md_nfork + 1;
    mc_hst(md_st + MD_PK, v2m_kfork);
    mc_hst(md_st + MD_PFL, md_fl);
    mc_hst(md_st + MD_PGEN, v2m_gfork);
    mc_hst(md_st + MD_START, n);
    mc_wake(0, md_st + MD_START, 1);
    md_flfork = md_fl;
    md_nfork = n;
    v2m_pid = 1000 + n;
    return 1000 + n;
}

// wait4: the stager's own pid runs; a merge's is its EXIT word.
@trusted("mc harness: model of store/v2_wal_file.tl v2wd_wait") fn v2wd_wait(pid: u64, nohang: u64) -> u64 {
    if pid <= 1000 {
        return V2WD_RUN;
    }
    let n = pid - 1000;
    let it = 0;
    while it < 100000 fuel 100000 {
        let e = mc_hld(md_st + MD_EXIT);
        if e >= n {
            return 0;
        }
        if nohang == 1 {
            return V2WD_RUN;
        }
        mc_wait(0, md_st + MD_EXIT, e, 0);
        it = it + 1;
    }
    return V2WD_RUN;
}

// The adoption: the superblock the merge flipped, its pages, its layers gone.
@trusted("mc harness: model of store/v2_merge.tl v2m_adopt") fn v2m_adopt() -> u64 {
    let g = mc_hld(md_st + MD_SBGEN);
    let lo = mc_hld(md_st + MD_SBLO);
    let n = mc_hld(md_st + MD_SBN);
    if g != v2m_gfork + 1 || lo != md_flfork || n != v2m_kfork {
        mc_fail(2, g, lo);
    }
    let i = 0;
    while i < n && i < 16 fuel 16 {
        if mc_hld(md_st + MD_PG + 8 * (lo + i)) != md_tag(g, i) {
            mc_fail(3, lo + i, g);
        }
        i = i + 1;
    }
    v2_gen = g;
    md_fl = lo + n;
    md_fc = md_fc - n;
    md_merged = md_merged + n;
    // v2m_stat(1), which d3x_mnote reads to see the adoption
    v2m_adopts = wadd(v2m_adopts, 1);
    return 0;
}

// ---- the stager's other callees ----

@trusted("mc harness: model of node/state_disk3_stx.tl d3x_apply: a merge seen ended adopted first (d3x_adopt_pre), the entry finalized (a layer), v2m_after as v2_finalize_given runs it, then d3x_mnote") fn d3x_apply(q: u64) -> u64 {
    d3x_q = q;
    d3x_adopt_pre();
    let ep = d3x_er(q, 3);
    mc_hst(d3x_c + D3X_STARTED, ep);
    md_fc = md_fc + 1;
    let rc = v2m_after();
    if rc != 0 {
        mc_fail(4, rc, q);
    }
    d3x_sx_pub();
    d3x_mnote();
    mc_hst(d3x_c + D3X_DONE, ep);
    md_napplied = md_napplied + 1;
    return 0;
}

// The stager's loop top: once it finalized every entry and forked every
// restart asked, it ends (the real one dies with the node): the merge child
// told to go, its stores drained.
@trusted("mc harness: the stager's end") fn r3_reap_forked() -> u64 {
    if md_napplied >= md_ne && md_nr3 >= md_nr {
        mc_hst(md_st + MD_START, 18446744073709551615);
        mc_wake(0, md_st + MD_START, 1);
        mc_fence(0);
        mc_die();
    }
    return 0;
}

@trusted("mc harness: stub") fn r3_reaped(k: u64) -> u64 { return 0; }
@trusted("mc harness: stub") fn v2wd_pdeath(p: u64) -> u64 { return 0; }
@trusted("mc harness: stub") fn v2l_set_owner(p: u64) -> u64 { return 0; }
@trusted("mc harness: stub") fn r3s_getpid() -> u64 { return 0; }
@trusted("mc harness: stub") fn r3s_exit(code: u64) -> ! { mc_fail(700 + code % 100, code, 0); mc_exit_now(96); return 0; }
@trusted("mc harness: stub") fn d3_rc(rc: u64, tag: u64) -> u64 { mc_fail(800 + tag % 100, rc, 0); return 0; }
@trusted("mc harness: stub") fn d3x_dead(st: u64) -> ! { mc_fail(7, st, 0); mc_exit_now(96); return 0; }
@trusted("mc harness: stub (the entry's bytes in the ring are not modelled)") fn d3x_put_at(pos: u64, src: u64, sn: u64, si: u64, n: u64) -> u64 { return 0; }
@trusted("mc harness: stub") fn v3t_cp32(d: u64, dn: u64, di: u64, s: u64, sn: u64, si: u64) -> u64 { return 0; }
@trusted("mc harness: store/pages.tl's pf_w64 on the validator's private header buffer (the store's page code does not link here)") fn pf_w64(p: u64, n: u64, i: u64, v: u64) -> u64 {
    if i > n || n - i < 8 {
        exit(96);
    }
    store64(p + i, v);
    return 0;
}
@trusted("mc harness: stub") fn d3x_ro_fill() -> u64 { return 0; }
@trusted("mc harness: stub") fn d3x_ro_add(a: u64, n: u64) -> u64 { return 0; }
@trusted("mc harness: stub") fn r3_sh() -> u64 { return 0; }
@trusted("mc harness: stub (the test builds' canary hook: state_disk3_canary_none.tl's)") fn d3t_x_ro(ron: u64) -> u64 { return ron; }

// ---- the stager's timings, logs and shared index (not the restart's) ----

var md_clk: u64;
@trusted("mc harness: a clock (the timings it feeds are stubs)") fn r3s_now() -> u64 {
    md_clk = md_clk + 1;
    return md_clk;
}
@trusted("mc harness: stub (a timing counter on the control page nobody reads)") fn d3x_cadd(off: u64, v: u64) -> u64 { return 0; }
@trusted("mc harness: stub (a timing maximum on the control page nobody reads)") fn d3x_cmax(off: u64, v: u64) -> u64 { return 0; }
@trusted("mc harness: stub (the X settle line: TL_D3X_LOG)") fn d3x_sline(q: u64, wns: u64, mns: u64, k: u64) -> u64 { return 0; }
@trusted("mc harness: stub (the X lines' wall clock: TL_D3X_LOG)") fn d3x_wall() -> u64 { return 0; }
@trusted("mc harness: stub (the X lines: TL_D3X_LOG, d3x_log 0 here)") fn d3_say(m: u64, n: u64) -> u64 { return 0; }
// store/v2_merge.tl v2m_stat's forks and adoptions (its other counters'
// @range declarations are not kept): d3x_mnote and d3x_adopt_pre see a
// fork or an adoption by them.
@trusted("mc harness: store/v2_merge.tl v2m_stat 0 and 1") fn v2m_stat(i: u64) -> u64 {
    if i == 0 {
        return v2m_forks;
    }
    if i == 1 {
        return v2m_adopts;
    }
    return 0;
}
// d3x_sx_pub publishes the adopted generation's index for the validator's
// view advance (store/v2.tl v2sx_publish, TL_V2_SHX): not the restart's
// protocol, and nobody here advances a view.
@trusted("mc harness: stub (the shared index, TL_V2_SHX: the view advance's, not the restart's)") fn d3x_sx_pub() -> u64 { return 0; }

// d3x_mwatch reads the watched merge child's /proc/<pid>/stat without
// waiting: it sees it ended (a zombie, d3x_mz 1) once the child exited.
// Its CPU and bytes-written counts are not modelled.
@trusted("mc harness: model of node/state_disk3_stx.tl d3x_mwatch: the child seen ended once its EXIT word holds it") fn d3x_mwatch() -> u64 {
    if d3x_on != 2 || d3x_mpid <= 1000 || d3x_mz == 1 {
        return 0;
    }
    if mc_hld(md_st + MD_EXIT) >= d3x_mpid - 1000 {
        d3x_mz = 1;
        d3x_mend = r3s_now();
    }
    return 0;
}

// The only nap the kept code takes is d3x_mwait's, between two looks at
// the merge child: a sleep the schedule ends once the child exits (its
// EXIT wake), so a child that never exits shows as a deadlock (the real
// loop gives up after 10^8 naps and d3x_r3_settle fails 97).
@trusted("mc harness: model of store/v2_wal_file.tl v2wd_nap in d3x_mwait: asleep until the merge child exits") fn v2wd_nap(us: u64) -> u64 {
    if d3x_mpid <= 1000 {
        return mc_yield(0);
    }
    let e = mc_hld(md_st + MD_EXIT);
    if e >= d3x_mpid - 1000 {
        return 0;
    }
    mc_wait(0, md_st + MD_EXIT, e, 0);
    return 0;
}

@trusted("mc harness: v2's reader slots: each released once") fn v2e_release(s: u64) -> u64 {
    if s == 0 || s >= 64 || ((md_rel >> s) & 1) == 1 {
        mc_fail(5, s, md_rel);
    }
    md_rel = md_rel | (1 << s);
    return 0;
}

@trusted("mc harness: v2's reader slots") fn v2e_reserve_gen() -> u64 {
    md_nslot = md_nslot + 1;
    return 8 + md_nslot;
}

// r3's control page: worker 0's slot word (the others' are never named).
@trusted("mc harness: r3's control page, its first worker's R3_C_SLOT") fn r3_shr(off: u64) -> u64 {
    if off == R3_C_SLOT {
        return mc_hld(md_r3c + off);
    }
    return 0;
}

@trusted("mc harness: r3's control page, its first worker's R3_C_SLOT") fn r3_shw(off: u64, v: u64) -> u64 {
    if off == R3_C_SLOT {
        return mc_hst(md_r3c + off, v);
    }
    if v != 0 {
        mc_fail(13, off, v);
    }
    return 0;
}

// The new workers fork here: the store they read is the pages alone, every
// finalized entry in them.
@trusted("mc harness: r3_fork_workers' precondition") fn r3_fork_workers(nw: u64, fl: u64, ro: u64, ron: u64) -> u64 {
    if md_fc != 0 || v2m_busy != 0 || md_merged != md_napplied {
        mc_fail(10, md_fc, md_merged);
    }
    if mc_hld(md_st + MD_SBGEN) != v2_gen {
        mc_fail(10, v2_gen, 99);
    }
    md_nr3 = md_nr3 + 1;
    return 0;
}

// ---- the run ----

@trusted("mc harness: the run root's setup") fn mch_setup() -> u64 {
    d3x_c = xo_map(D3X_CRB, XO_POP);
    md_st = xo_map(4096, XO_POP);
    md_r3c = xo_map(4096, XO_POP);
    d3x_pid = 77;
    mc_shared(d3x_c, D3X_CRB);
    mc_quiet(d3x_c + D3X_NS, 16);
    mc_shared(md_st, MD_PG);
    mc_data(md_st + MD_PG, 8 * MD_NPG);
    mc_handoff(md_r3c + R3_C_SLOT, 8);
    return 0;
}

@trusted("mc harness") fn mch_np() -> u64 {
    return 3;
}

// state_disk3_r3.tl d3s_xrestart's steps before the request: r3_stop (r3's
// slice), r3_rings_reset (the control page zeroed), the validator's
// reader slots handed to the stager, then the request.
@trusted("mc harness: the validator's restart") fn md_restart() -> u64 {
    mc_hst(md_r3c + R3_C_SLOT, 0);
    let w = 0;
    while w < 16 fuel 16 {
        if v3p_slot[w] != 0 {
            r3_shw(1024 * w + R3_C_SLOT, v3p_slot[w]);
            v3p_slot[w] = 0;
        }
        w = w + 1;
    }
    let pq = d3x_r3_request(1, 0);
    if pq == D3X_NONE || pq > d3x_put {
        mc_fail(8, pq, d3x_put);
    }
    if md_dr == 1 && pq != d3x_put {
        // drained first: the stager had taken every entry, so P is the end
        mc_fail(14, pq, d3x_put);
    }
    return 0;
}

@trusted("mc harness: the validator") fn md_val() -> u64 {
    d3x_on = 1;
    d3x_alloc = md_ne;
    d3x_put = 0;
    v3p_slot[0] = MD_VSLOT;
    let e = 0;
    while e < md_ne && e < 16 fuel 16 {
        if ((md_rq >> e) & 1) == 1 {
            if md_dr == 1 {
                d3x_drain();
            }
            md_restart();
        }
        d3x_publish(e, e + 1, bufaddr(md_root));
        e = e + 1;
    }
    d3x_drain();
    let t = mc_hld(d3x_c + D3X_TAKEN);
    if t != md_ne {
        mc_fail(11, t, md_ne);
    }
    mc_result(t);
    return 0;
}

@trusted("mc harness: the merge child: one merge per fork, from the image the fork handed it") fn md_merger() -> u64 {
    let last = 0;
    let it = 0;
    while it < 100000 fuel 100000 {
        it = it + 1;
        let s = mc_hld(md_st + MD_START);
        if s == last {
            mc_wait(0, md_st + MD_START, s, 0);
            continue;
        }
        if s == 18446744073709551615 {
            break;
        }
        let k = mc_hld(md_st + MD_PK);
        let fl = mc_hld(md_st + MD_PFL);
        let g = mc_hld(md_st + MD_PGEN);
        md_write(fl, k, g);
        mc_hst(md_st + MD_EXIT, s);
        mc_wake(0, md_st + MD_EXIT, 1);
        last = s;
    }
    return 0;
}

@trusted("mc harness") fn mch_proc(p: u64) -> u64 {
    if p == 0 {
        return md_val();
    }
    if p == 1 {
        d3x_child(1);
        return 0;
    }
    return md_merger();
}

// mc_d3x NE RQ DR K CF PB RUNS TOUT
@trusted("mc harness: the arguments, the exploration") fn md_main() -> u64 {
    md_ne = mv_argnum(1, 2);
    md_rq = mv_argnum(2, 2);
    md_dr = mv_argnum(3, 0);
    md_k = mv_argnum(4, 1);
    md_cf = mv_argnum(5, 1);
    let pb = mv_argnum(6, 2);
    let runs = mv_argnum(7, 1000000);
    let tout = mv_argnum(8, 0);
    // every restart before an entry: the stager's last wait is then for
    // an entry the validator publishes (a restart after the last entry
    // would leave it waiting for the next, which the harness never sends)
    if md_ne > 8 || md_ne == 0 || md_k == 0 || (md_rq >> md_ne) != 0 {
        return 2;
    }
    if runs == 0 {
        runs = 1000000;
    }
    let e = 0;
    while e <= md_ne && e < 16 fuel 16 {
        md_nr = md_nr + ((md_rq >> e) & 1);
        e = e + 1;
    }
    mc_set_shard(mv_argnum(18, 0), mv_argnum(19, 1));
    let r = mc_explore(pb, runs, tout, 1);
    if mv_argnum(20, 0) == 1 {
        mc_dump_cov(3);
    }
    return r;
}

fn main() -> u64 {
    return md_main();
}
