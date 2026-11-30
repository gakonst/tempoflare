// mc_px: TL_PAR's and TL_PARX's worker handshakes and the warm-build
// mailbox (src-tl/node/import.tl, src-tl/exec/par_ahead.tl, both run
// instrumented by tests/conc/inst.pl inside the follower build: see
// tests/conc/px.files) under the model checker (src-tl/tests/mc.tl).
//
// Participant 0 is the committer and runs the real imp_px_exec (the wait
// for a transaction's record, its dead checks and naps); the workers are
// participants 1..NW. A worker's body is the harness's: the steps of
// imp_px_child_aff (or pax_child) that touch shared memory, copied in
// order with the line of import.tl / par_ahead.tl each copies (the
// harness's accesses print as harness:LINE, LINE that line), calling the
// real imp_px_pub, imp_px_beat, imp_px_bar and pax_bar. Every transaction
// is one bad-signature legacy transaction, so imp_px_exec ends in its own
// sender recovery (IfRes.Unavailable) whatever record a worker published,
// never in exec_tx: the wait and its give-ups are what is checked.
//
// Deaths: mc_die (a worker dies), mch_kill (the committer's imp_px_stop
// kills the rest); wait4 in imp_px_reap / imp_px_pdone is mch_reap (an
// edit in px.files): a participant that died or finished, its store
// buffer drained (an exit is serializing), is reaped.
//
//   mc_px par NW N DIE AT AFF WORK PB RUNS TOUT CAN   TL_PAR (imp_px_on 1):
//       N transactions, sender k % NW, owner (k + 1) % NW, each run by its
//       owner in WORK sched_yields before its record is published (its
//       exec_par_run: a committer that looks for a record before it is in
//       spins PX_NAP_SPIN looks, then naps); worker DIE (1..NW, 0 none)
//       dies at AT (1 after its phase 1, 2 before its first publish of
//       phase 2). Checks: 10 imp_px_exec's result, 11 a nap
//       after the block's workers were given up (imp_px_dall), 12 a record
//       given up with every worker live, 13 more than PX_LATE_NAPS naps in
//       the block.
//   mc_px ahead DIE WAIT PB RUNS TOUT CAN   TL_PARX (imp_px_on 2, TL_PARX_WAIT
//       WAIT): the committer waits for window transaction 2, owned by
//       worker A; A and B store their phase-1 words and pass pax_bar, then
//       A publishes. DIE 2: B exits (status 0, as #654's sibling did)
//       before its word; 3: B is killed there. Checks: 30
//       imp_px_exec's result, 31 a transaction given up (header still
//       pending) with no pending fallback (imp_po_push, #654), 32 a record
//       past a dead sibling's barrier.
//   mc_px wm N STALE PB RUNS TOUT CAN   warm builds (TL_WARM_BUILD): builder
//       B posts a build of N transactions to one persistent worker
//       (imp_wm_hand's post, real: px.files cuts it out as imp_wm_post),
//       commits it (imp_px_exec, imp_px_pool 1) and ends it (imp_wm_done);
//       participant 1 is, with STALE 1, builder A whose earlier build ends
//       meanwhile (imp_wm_done of generation 1), else a second builder like
//       B (STALE 2: one that posts only while builder 0, the speculative
//       child, is not building: the proposed fix). Checks: 40 a builder's own transaction given up, 43 two builders
//       holding the workers at once.
//   mc_px bar NW G DIE PB RUNS TOUT   imp_px_bar: NW workers pass G
//       epochs, each through the words at 256 then 512 with the epoch (as
//       imp_px_shard does), writing its data slot before the first and
//       reading every slot between them (check 20); worker DIE dies
//       before its store of epoch 1.

var mx_mode: u64;
var mx_nw: u64;
var mx_n: u64;
var mx_die: u64;
var mx_at: u64;
var mx_aff: u64;
var mx_work: u64;
var mx_g: u64;
var mx_tx: u64;
var mx_chk: u64;
var mx_arg: [u8; 16];
var mx_can: u64;

// The case's canary (its last argument): px.files' edits put a past bug
// (or a proposed fix) into the copies of import.tl and par_ahead.tl, each
// on only while the canary is its number:
//   1  TL_PAR's committer naps after its workers were given up
//      (px_wait_given_up: imp_px_exec's imp_px_dall break gone)
//   2  the proposed fix of the publish/nap race: imp_px_pub fences
//      between its state store and its load of the wake word
//   3  #654: no sibling-loss break in imp_px_exec and imp_px_anydead
//      blind to a window worker that exited
//   4  #654's fallback: the push after the wait loop gone
//   5  warm builds' stale generation (wm_stale_done): imp_wm_done leaves
//      the latest posted generation, not its own
//   6  (the harness's worker) phase 2 does not wait for the phase-1 marks:
//      the owner's read-modify-write of a header's word 56 races the
//      sender worker's store
//   7  imp_wm_hand's post fences after its last store, so a second
//      builder's holder check sees it as soon as it is made
@trusted("mc harness: the canary test") fn mch_can(n: u64) -> u64 {
    if mx_can == n {
        return 1;
    }
    return 0;
}

// Canary 2's fence (mc_fence: the store buffer drained), at line LINE.
@trusted("mc harness: the proposed fix's fence") fn mch_fix_fence(line: u64) -> u64 {
    if mx_can == 2 {
        mc_fence(line);
    }
    return 0;
}

// Canary 7's fence after imp_wm_hand's post.
@trusted("mc harness: a fence after the post") fn mch_post_fence(line: u64) -> u64 {
    if mx_can == 7 {
        mc_fence(line);
    }
    return 0;
}

// ---- deaths and reaping ----

// A worker's pid in imp_px_pid: MX_FPID + its participant index, past any
// pid_max (2^22), so imp_px_stop's kill(2) and wait4(2) of it are ESRCH
// and ECHILD (the run root kills the participants at the run's end).
const MX_FPID = 2147418112;

// wait4(pid, WNOHANG) of a worker (px.files' edit of imp_px_reap and
// imp_px_pdone): pid once that participant died or finished and its
// stores reached memory, its status in imp_px_st (9: killed); 0 while it
// runs; -ECHILD for a pid that is no participant.
@trusted("mc harness: wait4 of a participant: reads the MC page's process blocks; outside a run the real wait4(pid, imp_px_st, WNOHANG)") fn mch_reap(pid: u64) -> u64 {
    if mc_me == 0 {
        return syscall6(61, pid, bufaddr(imp_px_st), 1, 0, 0, 0);
    }
    if pid < MX_FPID || pid - MX_FPID >= mc_np() {
        return 18446744073709551606;
    }
    let q = pid - MX_FPID;
    let s = pw(q, PS_STATE);
    if mch_gone(q) == 1 {
        if s == MCP_DEAD {
            store64(bufaddr(imp_px_st), 9);
        } else {
            store64(bufaddr(imp_px_st), 0);
        }
        return pid;
    }
    return 0;
}

// 1 once participant q died or finished and its stores reached memory (an
// exit drains them; a death by mc_die lost them): what wait4 or kill(2)
// then tells another process is ordered after everything q did, so the
// running participant's clock takes q's.
@trusted("mc harness: participant q's state in the MC page's process blocks; its clock joined into the running one's") fn mch_gone(q: u64) -> u64 {
    if q >= MC_MAXP || q >= mc_np() {
        return 0;
    }
    let s = pw(q, PS_STATE);
    if (s == MCP_DONE || s == MCP_DEAD) && pw(q, PS_BH) == pw(q, PS_BT) {
        mc_join(mc_me - 1, MC_PB0 + q * MC_PBW + PS_VC);
        return 1;
    }
    return 0;
}

// Each participant's real pid (its first act: a raw store, seen at once),
// for kill(pid, 0) of a builder (mch_kill0).
var mx_pids: u64;

// Participant q killed by the running one (imp_px_stop's group kill): it
// never runs again; stores already in its buffer still reach memory.
@trusted("mc harness: marks participant q dead in the MC page's process blocks") fn mch_kill(q: u64) -> u64 {
    if q < MC_MAXP && q < mc_np() && mc_alive(q) == 1 {
        pws(q, PS_STATE, MCP_DEAD);
        mc_ev(mc_me - 1, ME_EXIT, 2, q, 0);
    }
    return 0;
}

// ---- TL_PAR: the committer and the affinity workers ----

@trusted("mc harness: owner of transaction k") fn mx_owner(k: u64) -> u64 {
    return (k + 1) % mx_nw;
}

@trusted("mc harness: the run root's setup of TL_PAR's shared mapping and the committer's globals") fn mx_par_setup() -> u64 {
    imp_px_mem = nd_mmap_shared(PX_MEMSZ);
    imp_px_on = 1;
    imp_px_w = mx_nw;
    if mx_nw <= PX_MAXK {
        imp_px_nk = mx_nw;
    }
    imp_px_aff = mx_aff;
    imp_px_pool = 0;
    imp_px_dall = 0;
    imp_px_bad = 0;
    imp_px_nowk = 0;
    imp_px_xptr = 0;
    imp_px_tim = 0;
    imp_px_n1nap = 0;
    imp_px_n1self = 0;
    imp_px_n1late = 0;
    let w = 0;
    while w < PX_MAXK fuel PX_MAXK {
        imp_px_unk[w] = 0;
        w = w + 1;
    }
    let k = 0;
    while k < mx_n fuel 64 {
        store8(imp_px_need + k, 1);
        let h = ipx_h(k);
        mc_shared(h, 8);             // state: the publication word
        mc_data(h + 8, 40);          // record offset and length, sender
        mc_shared(h + 48, 8);        // bytes 52..55: the phase-1 mark and flags
        mc_data(h + 56, 16);         // timing (two writers), tag
        k = k + 1;
    }
    let sl = imp_px_slots();
    mc_shared(sl + 16 * PX_MAXW, 8);           // imp_px_nap's wake word
    mc_quiet(sl + PX_BEAT_OFF, 8 * mx_nw);     // beats: only persistent workers' committer reads them
    return 0;
}

// Worker w: imp_px_child_aff's shared-memory steps (import.tl 4872-4973).
@trusted("mc harness: TL_PAR worker w, the steps of imp_px_child_aff over the shared headers") fn mx_par_worker(w: u64) -> u64 {
    let nw = mx_nw;
    let n = mx_n;
    if mx_die == w + 1 && mx_at == 0 {
        mc_die();
    }
    // phase 1: the senders of k = w, w + nw, ... (4872-4907): a sender's
    // timing, then the mark
    let k = w;
    while k < n fuel 64 {
        let h_1 = ipx_h(k);
        mc_st64(4894, h_1 + 56, 7);              // store64(h_1 + 56, recovery time)
        mc_st8(4897, h_1 + 52, 1);               // store8(h_1 + 52, 1)
        imp_px_beat(w);
        k = k + nw;
    }
    imp_px_beat(w);
    if mx_die == w + 1 && mx_at == 1 {
        mc_fence(1);                 // it dies later: its phase-1 stores are in memory
        mc_die();
    }
    // phase 2 (4916-4973): every mark, then its own transactions' records
    k = 0;
    while k < n fuel 64 {
        let h_2 = ipx_h(k);
        let s = 0;
        while mch_can(6) == 0 && mc_ld8(4918, h_2 + 52) == 0 && s < 100000 fuel 100000 {
            mc_yield(4919);
            s = s + 1;
        }
        if mx_owner(k) == w {
            if mx_die == w + 1 && mx_at == 2 {
                mc_fence(2);
                mc_die();
            }
            let y = 0;
            while y < mx_work fuel 64 {
                mc_yield(4945);                                   // exec_par_run
                y = y + 1;
            }
            mc_st64(4954, h_2 + 64, w + 1);                       // store64(h_2 + 64, tag)
            mc_st64(4960, h_2 + 56, mc_ld64(4960, h_2 + 56) | 4294967296);
            imp_px_pub(h_2, 2);                                   // len 0: run here
        }
        imp_px_beat(w);
        k = k + 1;
    }
    return 0;
}

// The committer: imp_execute's loop over the block (imp_px_exec each
// transaction), then imp_px_stop (the rest of the workers killed).
@trusted("mc harness: TL_PAR's committer over the real imp_px_exec") fn mx_par_commit() -> u64 {
    let w = 0;
    while w < mx_nw fuel 16 {
        px_set(w, MX_FPID + w + 1);
        w = w + 1;
    }
    let d0 = MC_NONE;
    let k = 0;
    while k < mx_n fuel 64 {
        let r = imp_px_exec(k, mx_tx, imp_env);
        if r != IfRes.Unavailable {
            mc_fail(10, k, r);
        }
        let st = mc_ld64(0, ipx_h(k));
        if st == 0 && imp_px_dall == 0 && imp_px_bad == 0 && mx_die == 0 {
            mc_fail(12, k, imp_px_n1nap);
        }
        if imp_px_dall == 1 && d0 == MC_NONE {
            d0 = imp_px_n1nap;
        }
        k = k + 1;
    }
    if d0 != MC_NONE && imp_px_n1nap != d0 {
        mc_fail(11, d0, imp_px_n1nap);
    }
    if imp_px_n1nap > PX_LATE_NAPS {
        mc_fail(13, imp_px_n1nap, 0);
    }
    // imp_px_stop: the workers left are killed (mch_kill: they never run
    // again; imp_px_stop's own kill(2) and wait4(2) of the fake pids fail)
    w = 0;
    while w < mx_nw fuel 16 {
        mch_kill(w + 1);
        w = w + 1;
    }
    imp_px_stop();
    // every worker slot emptied (imp_px_stop leaves none parked; the loop
    // is the PxWorker session's emptier, so the committer, whose
    // imp_px_exec reaches the worker table, returns with none parked)
    let u = 0;
    while u < PX_MAXK fuel PX_MAXK {
        let c = px_unpark(u);
        if c != 0 {
            px_reaped(c);
        }
        u = u + 1;
    }
    return 0;
}

// ---- TL_PARX: the cross-block phase-1 barrier (#654) ----

const MX_GK = 2;                     // the window transaction the committer waits for (imp_pa_g)

@trusted("mc harness: the run root's setup of TL_PARX's table (pax_tab) and the committer's globals, as tests/node/parx_recovery's driver sets them") fn mx_parx_setup() -> u64 {
    let t = nd_mmap_shared(PAX_REG0);
    if t >= 140737488355328 {
        exit(96);
    }
    pax_tab = t;
    pax_w = 2;
    pax_live = 2;
    pax_gen = 1;
    pax_sched = 0;
    imp_px_on = 2;
    imp_pa_gen = 1;
    imp_pa_g = MX_GK;
    imp_pa_tab = t;
    imp_pa_hdr = t + IMP_PA_HDR0;
    imp_px_mem = nd_mmap_shared(PX_MEMSZ);
    imp_px_nk = 2;
    imp_px_w = 2;
    imp_px_pool = 0;
    imp_px_bad = 0;
    imp_px_dall = 0;
    imp_px_aff = 0;
    imp_pa_wait = mx_aff;            // TL_PARX_WAIT
    imp_px_xptr = 0;
    imp_px_tim = 0;
    imp_px_unk[0] = 0;
    imp_px_unk[1] = 0;
    imp_po_clear();
    store8(imp_px_need, 1);
    let h = imp_pa_hdr + PX_HDR * MX_GK;
    store64(h, 1 << 8);              // pending, this window
    store64(h + 24, 1);              // owner + 1: A
    mc_shared(t, 16);                // the phase-1 words (ctl + 8 w)
    mc_shared(t + PAX_GEN, 8);
    mc_shared(t + PAX_QUIT, 8);
    mc_shared(t + PAX_POS, 8);
    mc_shared(h, 8);                 // state
    mc_data(h + 8, 16);              // record offset, length
    mc_shared(h + 24, 8);            // owner + 1 (TL_PX_SCHED may move it)
    mc_data(h + 56, 16);
    return 0;
}

// Worker w (A = 0 owns the transaction, B = 1 does not): pax_child's
// phase-1 word (par_ahead.tl 2053), the phase-1 barrier (pax_bar, 2063),
// then A's record (pax_p2_block 2576-2577: here state 3, its sender
// failed, so imp_px_exec ends in its own recovery). B dies before its
// word when DIE.
@trusted("mc harness: TL_PARX worker w, pax_child's steps over the real pax_tst, pax_bar and pax_hst") fn mx_parx_worker(w: u64) -> u64 {
    pax_wid = w;
    if mx_die == 2 && w == 1 {
        return 0;                    // B exits (status 0) before its word
    }
    if mx_die == 3 && w == 1 {
        mc_die();                    // B is killed before its word
    }
    pax_tst(8 * w, (pax_gen << 24) | 1);
    if pax_bar(1) == 0 {
        return 0;                    // the committer moved past the window
    }
    if w == 0 {
        pax_hst(MX_GK, 2, 0);
        pax_hst(MX_GK, 0, (pax_gen << 8) | 3);
    }
    return 0;
}

// The committer: imp_px_exec of the transaction, then the window's end
// (PAX_GEN moves: the workers leave it), then the workers stopped.
@trusted("mc harness: TL_PARX's committer over the real imp_px_exec") fn mx_parx_commit() -> u64 {
    px_set(0, MX_FPID + 1);
    px_set(1, MX_FPID + 2);
    let r = imp_px_exec(0, mx_tx, imp_env);
    if r != IfRes.Unavailable {
        mc_fail(30, r, 0);
    }
    let h = imp_pa_hdr + PX_HDR * MX_GK;
    let st = imp_px_state(h);
    if st == 0 && (imp_pon != 1 || imp_po[0] != MX_GK) {
        mc_fail(31, imp_pon, imp_po[0]);       // given up with no pending fallback
    }
    if st != 0 && mx_die != 0 {
        mc_fail(32, st, 0);                    // a record past a dead sibling's barrier
    }
    pax_tst(PAX_GEN, 2);                       // pax_after: the next window
    mch_kill(1);
    mch_kill(2);
    let u = 0;
    while u < PX_MAXK fuel PX_MAXK {
        let c = px_unpark(u);
        if c != 0 {
            px_reaped(c);
        }
        u = u + 1;
    }
    return 0;
}

// ---- warm builds: the mailbox (imp_wm_*) and a persistent worker ----

var mx_bx: u64;
var mx_stop: u64;                    // harness: the builders ended (the worker leaves)
var mx_raw: [u8; 16];

@trusted("mc harness: the run root's setup of the mailbox, the payload, TL_PAR's mapping for persistent workers and the committers' globals") fn mx_wm_setup() -> u64 {
    imp_px_mem = nd_mmap_shared(PX_MEMSZ);
    imp_wm_map();
    imp_wm = 1;
    imp_px_on = 1;
    imp_px_w = 1;
    imp_px_nk = 1;
    imp_px_min = 1;
    imp_px_aff = 1;
    imp_px_pool = 1;
    imp_px_role = 0;
    imp_px_dall = 0;
    imp_px_bad = 0;
    imp_px_nowk = 0;
    imp_px_xptr = 0;
    imp_px_tim = 0;
    imp_px_unk[0] = 0;
    imp_hint_n = 0;
    imp_b_preal = 0;
    let bx = imp_wm_box;
    mx_bx = bx;
    // generation 1 was a build of A's that the worker ran (its done word
    // 2 * 1); A has not called imp_wm_done yet (imp_wm_pend), nobody holds
    // the workers (word 40)
    store64(bx, 1);
    store64(bx + 8, 1);
    store64(imp_wm_pay, 1);
    store64(imp_px_slots() + PX_DONE_OFF, 2);
    mc_shared(bx, 48);               // words 0 .. 40
    mc_data(imp_wm_pay, 128);        // the payload's head (its raw block is 8 bytes here)
    let k = 0;
    while k < mx_n fuel 64 {
        store8(imp_px_need + k, 1);
        let h = ipx_h(k);
        mc_shared(h, 8);
        mc_data(h + 8, 40);
        mc_shared(h + 48, 8);
        mc_data(h + 56, 16);
        k = k + 1;
    }
    let sl = imp_px_slots();
    mc_shared(sl + 16 * PX_MAXW, 8);           // imp_px_nap's wake word
    mc_shared(sl + PX_DONE_OFF, 8);            // the worker's done word
    mc_shared(sl + PX_BEAT_OFF, 8);            // its beat (the pool's late check reads it)
    mx_stop = nd_mmap_shared(4096);
    store64(mx_stop + 16, 1);
    mc_shared(mx_stop, 8);
    mc_shared(mx_stop + 16, 8);
    return 0;
}

// A builder (imp_wm_hand's post, then imp_execute as the committer, then
// imp_wm_done: propose.tl pr_build 2722-2724). Check 40: a transaction of
// its own build given up (no record) while it never left the build; 43:
// two builders held the workers at once.
@trusted("mc harness: a warm builder over the real imp_wm_post (imp_wm_hand's post), imp_px_exec and imp_wm_done") fn mx_wm_build(b: u64) -> u64 {
    imp_wm_g = 0;
    imp_wm_pend = 0;
    imp_px_dall = 0;
    imp_px_n1late = 0;
    imp_px_n1nap = 0;
    px_set(0, MX_FPID + mch_np() - 1);
    let raw = bufaddr(mx_raw);
    let posted = 0;
    if b == 0 || mx_at != 2 || mc_hld(mx_stop + 16) != 1 {
        // STALE 2, the proposed fix: the validator (builder 1) posts only
        // while its speculative child (builder 0) is not building
        // (vpx_wm_busy: the child's state word, 1 from before its fork)
        posted = imp_wm_post(raw, 8, mx_n, 0, 8);
    }
    if posted == 1 {
        let hc = mc_hld(mx_stop + 8);
        mc_hst(mx_stop + 8, hc + 1);
        if hc != 0 {
            mc_fail(43, b, hc);
        }
        let k = 0;
        while k < mx_n fuel 64 {
            let r = imp_px_exec(k, mx_tx, imp_env);
            if r != IfRes.Unavailable {
                mc_fail(10, k, r);
            }
            k = k + 1;
        }
        if imp_px_dall != 0 || imp_px_n1late != 0 {
            mc_fail(40, imp_px_n1late, imp_px_n1nap);
        }
        mc_hst(mx_stop + 8, mc_hld(mx_stop + 8) - 1);
    }
    imp_wm_done();
    if b == 0 {
        mc_hst(mx_stop + 16, 2);     // the speculative child's state word: built (pr_fx's h + 8)
    }
    imp_px_stop();
    let u = 0;
    while u < PX_MAXK fuel PX_MAXK {
        let c = px_unpark(u);
        if c != 0 {
            px_reaped(c);
        }
        u = u + 1;
    }
    return 0;
}

// The stale builder A (TL_WM_CANARY=1's fork): its build of generation 1
// ends now, whatever was posted since (imp_wm_done).
@trusted("mc harness: the stale builder over the real imp_wm_done") fn mx_wm_stale() -> u64 {
    imp_wm_g = 1;
    imp_wm_pend = 1;
    imp_wm_done();
    return 0;
}

// The persistent worker (vpx.tl vpx_worker 703-718, vpx_w_build): a new
// build generation at word 8 taken, its payload's generation the one it
// runs (imp_wm_cur), each transaction's record published unless the build
// was left (imp_wm_quit, import.tl 4921), then its done word. Idle, it
// waits on word 8 (the backstop's timeout: its polls) until the builders
// end.
@trusted("mc harness: a persistent worker's warm-build steps over the real imp_wm_quit, imp_px_pub and imp_px_beat") fn mx_wm_worker(w: u64) -> u64 {
    let bseen = 1;
    let it = 0;
    while it < 64 fuel 64 {
        it = it + 1;
        let bg = mc_hld(mx_bx + 8);
        if bg != bseen {
            bseen = bg;
            imp_px_beat(w);
            imp_wm_cur = mc_hld(imp_wm_pay);
            let k = 0;
            while k < mx_n fuel 64 {
                if imp_wm_cur != 0 && imp_wm_quit() == 1 {
                    break;
                }
                imp_px_pub(ipx_h(k), 2);
                imp_px_beat(w);
                k = k + 1;
            }
            imp_wm_cur = 0;
            mc_hst(imp_px_slots() + PX_DONE_OFF + 8 * w, wmul(2, bseen));
            continue;
        }
        if mc_hld(mx_stop) == 1 {
            return 0;
        }
        mc_wait(718, mx_bx + 8, bseen, 1);
    }
    return 0;
}

// kill(pid, 0) of a builder (px.files' edit of imp_wm_alive): -ESRCH once
// the participant with that pid died or finished (mch_gone), 0 while it
// runs.
@trusted("mc harness: kill(pid, 0) of a participant from the MC page's process blocks; outside a run the real kill(2)") fn mch_kill0(pid: u64) -> u64 {
    if mc_me == 0 {
        return syscall6(62, pid, 0, 0, 0, 0, 0);
    }
    let q = 0;
    let n = mc_np();
    while q < n && q < MC_MAXP fuel MC_MAXP {
        if load64(mx_pids + 8 * q) == pid {
            if mch_gone(q) == 0 {
                return 0;
            }
            return 18446744073709551613;
        }
        q = q + 1;
    }
    return 18446744073709551613;
}

// ---- imp_px_bar ----

@trusted("mc harness: the run root's setup of the sharded commit's barrier words (imp_px_kmem)") fn mx_bar_setup() -> u64 {
    imp_px_kmem = nd_mmap_shared(PX_KMSZ);
    imp_px_w = mx_nw;
    mc_shared(imp_px_kmem + 256, 8 * PX_MAXW);
    mc_shared(imp_px_kmem + 512, 8 * PX_MAXW);
    mx_chk = nd_mmap_shared(4096);
    mc_data(mx_chk, 4096);
    return 0;
}

@trusted("mc harness: barrier worker w on the real imp_px_bar") fn mx_bar_worker(w: u64) -> u64 {
    let g = 1;
    while g <= mx_g && g < 64 fuel 64 {
        if mx_die == w + 1 && g == 1 {
            mc_die();
        }
        mc_hst(mx_chk + 128 * w, g);
        imp_px_bar(256, w, g);                     // imp_px_shard's first barrier (5163)
        let v = 0;
        while v < mx_nw fuel 16 {
            let x = mc_hld(mx_chk + 128 * v);
            if x != g {
                mc_fail(20, v, x);
            }
            v = v + 1;
        }
        imp_px_bar(512, w, g);                     // its second (5206), the same epoch
        g = g + 1;
    }
    mc_result(g);
    return 0;
}

// ---- the harness ----

@trusted("mc harness") fn mch_setup() -> u64 {
    mx_pids = nd_mmap_shared(4096);
    if mx_mode == 'p' {
        return mx_par_setup();
    }
    if mx_mode == 'a' {
        return mx_parx_setup();
    }
    if mx_mode == 'w' {
        return mx_wm_setup();
    }
    return mx_bar_setup();
}

@trusted("mc harness") fn mch_np() -> u64 {
    if mx_mode == 'p' {
        return mx_nw + 1;
    }
    if mx_mode == 'a' {
        return 3;
    }
    if mx_mode == 'w' {
        return 3;
    }
    return mx_nw;
}

@trusted("mc harness") fn mch_proc(p: u64) -> u64 {
    store64(mx_pids + 8 * p, nd_getpid());
    if mx_mode == 'p' {
        if p == 0 {
            return mx_par_commit();
        }
        return mx_par_worker(p - 1);
    }
    if mx_mode == 'a' {
        if p == 0 {
            return mx_parx_commit();
        }
        return mx_parx_worker(p - 1);
    }
    if mx_mode == 'w' {
        if p == 0 {
            mx_wm_build(0);
        } else if p == 1 {
            if mx_at == 1 {
                mx_wm_stale();
            } else {
                mx_wm_build(1);
            }
        }
        if p < 2 {
            // the last builder out lets the worker go
            if mc_alive(1 - p) == 0 {
                mc_hst(mx_stop, 1);
            }
            return 0;
        }
        return mx_wm_worker(0);
    }
    return mx_bar_worker(p);
}

// One bad-signature legacy transaction (tests/node/parx_recovery's): its
// sender recovery fails, so imp_px_exec returns IfRes.Unavailable before
// exec_tx whatever its wait found.
@trusted("mc harness: node state for imp_px_exec: imp_init, then a decoded transaction in the pool") fn mx_node() -> u64 {
    tempo_schemas();
    imp_init(imp_sched_builtin(1337));
    let enc = arena_alloc(16);
    store8(enc, 201);                // RLP c9: nine empty legacy fields
    let i = 1;
    while i < 10 fuel 9 {
        store8(enc + i, 128);
        i = i + 1;
    }
    mx_tx = pool_alloc(1);
    if dec_tx(DEC_DEP, mx_tx, enc, 10) != 0 {
        exit(96);
    }
    return 0;
}

@trusted("the argv intrinsic: at most 12 bytes of argument 1 into the 16-byte mx_arg; its length") fn mx_argv1() -> u64 {
    return argv(1, mx_arg, 0, 12);
}

fn main() -> u64 {
    if argc() < 2 || mx_argv1() == 0 {
        return 2;
    }
    mx_mode = mx_arg[0];
    let pb = 2;
    let runs = 1000000;
    let tout = 0;
    if mx_mode == 'p' {
        mx_nw = mv_argnum(2, 2);
        mx_n = mv_argnum(3, 2);
        mx_die = mv_argnum(4, 0);
        mx_at = mv_argnum(5, 1);
        mx_aff = mv_argnum(6, 1);
        mx_work = mv_argnum(7, 0);
        pb = mv_argnum(8, 2);
        runs = mv_argnum(9, 1000000);
        tout = mv_argnum(10, 1);
        mx_can = mv_argnum(11, 0);
    } else if mx_mode == 'a' {
        mx_nw = 2;
        mx_die = mv_argnum(2, 0);
        mx_aff = mv_argnum(3, 1);
        pb = mv_argnum(4, 1);
        runs = mv_argnum(5, 1000000);
        tout = mv_argnum(6, 1);
        mx_can = mv_argnum(7, 0);
    } else if mx_mode == 'w' {
        mx_nw = 1;
        mx_n = mv_argnum(2, 1);
        mx_at = mv_argnum(3, 1);
        pb = mv_argnum(4, 1);
        runs = mv_argnum(5, 1000000);
        tout = mv_argnum(6, 1);
        mx_can = mv_argnum(7, 0);
    } else if mx_mode == 'b' {
        mx_nw = mv_argnum(2, 2);
        mx_g = mv_argnum(3, 2);
        mx_die = mv_argnum(4, 0);
        pb = mv_argnum(5, 2);
        runs = mv_argnum(6, 1000000);
        tout = mv_argnum(7, 0);
    } else {
        return 2;
    }
    if mx_nw == 0 || mx_nw > 7 || mx_n > 64 {
        return 2;
    }
    if runs == 0 {
        runs = 1000000;
    }
    mx_node();
    nd_shm_sparse = 1;               // no huge pages: each run's mapping is fresh, touched a few words
    mc_set_shard(mv_argnum(18, 0), mv_argnum(19, 1));
    // one writer per shared word where the protocol says so: imp_px_bar's
    // words, TL_PARX's phase-1 words, window words and header (TL_PAR's
    // header word 56 has two by design, the mailbox's words every builder)
    let sw = 0;
    if mx_mode == 'b' || mx_mode == 'a' {
        sw = 1;
    }
    let r = mc_explore(pb, runs, tout, sw);
    if mv_argnum(20, 0) == 1 {
        mc_dump_cov(3);
    }
    return r;
}

// the follower build's generated sf_exec.tl (node/sources.sh)
fn sf_exec_full() -> u64 { return 0; }

@kinds("a test harness: compares the model checker's MCP_ kinds as numbers");
