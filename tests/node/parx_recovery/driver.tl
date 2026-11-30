// Production pending-exit and ownership primitives, with real forked children.
// A is a test-local PX-record publisher, NOT pax_worker or an EVM executor.
// The bad-signature transaction stops before local exec_tx: this is NOT a
// valid-transaction/block replay or a faithful phase-2 sender-present fixture.
var pr_mem: u64;
var pr_addr: u64;
var pr_x: u64;
var pr_y: u64;
var pr_z: u64;
var pr_value: u64;
var pr_read: u64;
var pr_a: u64;
var pr_b: u64;
var pr_h: u64;
var pr_failed: u64;
var pr_checks: u64;

fn pr_want(id: u64, got: u64, want: u64) -> u64 {
    pr_checks = pr_checks + 1;
    if got != want {
        pr_failed = pr_failed + 1;
        put_num(id); put(32); put_num(got); put(32); put_num(want); put(10);
    }
    return 0;
}

fn pr_zero(p: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 4096 { store8(p + i, 0); i = i + 1; }
    return 0;
}

fn pr_word(p: u64, n: u64) -> u64 {
    pr_zero(p, 32);
    store8(p + 31, n);
    return 0;
}

fn pr_wait(p: u64, v: u64) -> u64 {
    let until = imp_now_ms() + 5000;
    while load64(p) != v fuel 100000000 {
        if imp_now_ms() >= until { return 0; }
        syscall6(24, 0, 0, 0, 0, 0, 0);
    }
    return load64(p) == v;
}

// Cleanup addresses only the two PIDs this fixture actually forked.
fn pr_reap(pid: u64, kill: u64) -> u64 {
    if pid == 0 { return 0; }
    if kill == 1 { syscall6(62, pid, 9, 0, 0, 0, 0); }
    let r = syscall6(61, pid, bufaddr(imp_px_st), 0, 0, 0, 0);
    while r == wsub(0, 4) fuel 1000000 {
        r = syscall6(61, pid, bufaddr(imp_px_st), 0, 0, 0, 0);
    }
    return r;
}

fn pr_done() -> u64 {
    if pr_a != 0 {
        let r = pr_reap(pr_a, 1);
        pr_want(901, r, pr_a);
        if r == pr_a || r == wsub(0, 10) { pr_a = 0; }
    }
    if pr_b != 0 {
        let r = pr_reap(pr_b, 1);
        pr_want(902, r, pr_b);
        if r == pr_b || r == wsub(0, 10) { pr_b = 0; }
    }
    px_gone(0);                          // reaped above (or never forked)
    px_gone(1);
    imp_px_nk = 0;
    put_num(pr_checks); put(32); put_num(pr_failed); put(10);
    flush();
    return pr_failed != 0;
}

// Actual PxKind.WSlot record: header32 + op104 + END8 + logs-length8.
fn pr_write(rec: u64, slot: u64, value: u64) -> u64 {
    pr_zero(rec, 160);
    store64(rec + 8, 1);
    store64(rec + 24, 144);
    let p = rec + 32;
    store64(p, PxKind.WSlot);
    mem_copy(p + 8, pr_addr, 20);
    mem_copy(p + 32, slot, 32);
    pr_word(p + 64, value);
    store64(p + 104, PxKind.End);
    return 0;
}

// Plain read X=1, then write Z=1; no speculated nonce or delta-window flags.
fn pr_later(rec: u64) -> u64 {
    pr_zero(rec, 320);
    store64(rec + 8, 1);
    store64(rec + 24, 304);
    let p = rec + 32;
    store64(p, PxKind.RSlot);
    mem_copy(p + 16, pr_addr, 20);
    mem_copy(p + 40, pr_x, 32);
    store64(p + 72, IfRes.Ok);
    pr_word(p + 80, 1);
    p = p + 160;
    store64(p, PxKind.WSlot);
    mem_copy(p + 8, pr_addr, 20);
    mem_copy(p + 32, pr_z, 32);
    pr_word(p + 64, 1);
    store64(p + 104, PxKind.End);
    return 0;
}

fn main() -> u64 {
    tempo_schemas();
    imp_init(imp_sched_builtin(1337));   // runner removes all inherited TL_* switches
    pr_mem = nd_mmap_shared(65536);
    pr_addr = arena_alloc(32);
    pr_x = arena_alloc(32);
    pr_y = arena_alloc(32);
    pr_z = arena_alloc(32);
    pr_value = arena_alloc(32);
    pr_read = arena_alloc(32);
    pr_zero(pr_addr, 32); store8(pr_addr + 19, 42);
    pr_word(pr_x, 1); pr_word(pr_y, 2); pr_word(pr_z, 3);
    pr_word(pr_value, 0);
    pr_want(101, state_begin_block(1, 0), IfRes.Ok);
    pr_want(102, state_set_account(pr_addr, 0, pr_value, imp_ehash), IfRes.Ok);
    exec_par_omode(1);
    exec_par_oclear(1);
    exec_par_begin(1);
    // Enable the REAL trace wrapper -> log hook -> owner-note chain.
    pax_lgm = nd_mmap(2 * PAX_LOGCAP);
    pax_lp = 0; pax_ln = 0; pax_wl = 1; pax_lbad = 0;
    let prior = pr_mem + 32768;
    pr_write(prior, pr_x, 2);
    exec_par_full(0); exec_par_own(1);
    pr_want(103, exec_par_commit(prior, 152, imp_env), IfRes.Ok);
    exec_par_own(0);
    pr_want(104, px_wreadk(pr_addr, pr_x), 1);
    pr_want(105, px_oread(PxKind.RSlot, pr_addr, pr_x, 1, 0), 0);
    pr_want(106, px_oon, 1);

    imp_px_on = 2; imp_pa_gen = 1; imp_pa_g = 2;
    imp_pa_tab = pr_mem; imp_pa_hdr = pr_mem + IMP_PA_HDR0;   // headers where import.tl's imp_pa_at reads them
    imp_px_mem = nd_mmap_shared(PX_MEMSZ); imp_px_nk = 2; imp_px_w = 2;   // the span global's own mapping
    imp_px_pool = 0; imp_px_unk[0] = 0; imp_px_unk[1] = 0;
    imp_px_bad = 0; imp_px_dall = 0; imp_px_aff = 0;
    imp_pa_wait = 1; imp_px_xptr = 0; imp_px_tim = 0;
    imp_po_clear();
    pr_h = imp_pa_hdr + PX_HDR * imp_pa_g;
    store64(pr_h, imp_pa_gen << 8);       // pending, generation matches
    store64(pr_h + 24, 1);              // live owner A
    store64(pr_h + 64, 0);              // sender not published: early recovery exit
    let skipped = pr_mem + 16384;
    pr_write(skipped, pr_x, 1);         // A-only speculative write, not applied here
    let encoded = arena_alloc(16);
    store8(encoded, 201);               // RLP c9: nine empty Legacy fields
    let i = 1;
    while i < 10 fuel 9 { store8(encoded + i, 128); i = i + 1; }
    let tx = pool_alloc(1);
    pr_want(107, dec_tx(DEC_DEP, tx, encoded, 10), 0);
    pr_want(108, recover_sender(tx, imp_senders) != IfRes.Ok, 1);
    if pr_failed != 0 { return pr_done(); }
    flush();
    let parent = nd_getpid();
    pr_a = syscall6(57, 0, 0, 0, 0, 0, 0);
    if pr_a == 0 {
        imp_pdeath(parent);
        store64(pr_mem + 2048, 1);      // A live and ready, but not published
        if pr_wait(pr_mem + 2056, 1) == 0 { syscall6(231, 42, 0, 0, 0, 0, 0); }
        store64(pr_h + 8, skipped - pr_mem);
        store64(pr_h + 16, 152);
        store64(pr_h, (imp_pa_gen << 8) | 1); // final production header publication
        store64(pr_mem + 2064, 1);
        syscall6(231, 0, 0, 0, 0, 0, 0);
    }
    if slt(pr_a, 0) == 1 { pr_a = 0; pr_want(109, 0, 1); return pr_done(); }
    pr_b = syscall6(57, 0, 0, 0, 0, 0, 0);
    if pr_b == 0 { imp_pdeath(parent); syscall6(231, 0, 0, 0, 0, 0, 0); }
    if slt(pr_b, 0) == 1 { pr_b = 0; pr_want(110, 0, 1); return pr_done(); }
    px_set(0, pr_a); px_set(1, pr_b);
    pr_want(111, pr_wait(pr_mem + 2048, 1), 1);
    if pr_failed != 0 { return pr_done(); }
    store8(imp_px_need, 1);
    let waits = imp_px_wn;
    pr_want(112, imp_px_exec(0, tx, imp_env), IfRes.Unavailable);
    pr_want(122, imp_px_wn, waits + 1);
    pr_want(123, imp_px_bad, 0);          // clean sibling exit, not a signal/error
    pr_want(113, imp_px_pid[1], 0);       // production anydead reaped B, not fixture
    if imp_px_pid[1] == 0 { pr_b = 0; }
    pr_want(114, imp_px_pid[0], pr_a);    // A really remained live during fallback
    pr_want(124, imp_px_dead(0), 0);     // real WNOHANG, not only a PID-table check
    if imp_px_pid[0] == 0 { pr_a = 0; }  // never kill a PID production already reaped
    pr_want(115, load64(pr_mem + 2064), 0); // cannot have published before return
    pr_want(201, imp_pon, 1);
    pr_want(202, imp_po[0], imp_pa_g);
    // Fixture-managed local write Y, NOT a claimed successful EVM execution.
    pr_word(pr_value, 1);
    pr_want(116, state_sstore(pr_addr, pr_y, pr_value), IfRes.Ok);
    store64(pr_mem + 2056, 1);
    pr_want(117, pr_wait(pr_mem + 2064, 1), 1);
    if load64(pr_mem + 2064) != 1 { return pr_done(); }
    let apid = pr_a;
    let ar = pr_reap(apid, 0);
    pr_want(118, ar, apid);
    pr_want(119, load64(bufaddr(imp_px_st)) & 65535, 0);
    if ar == apid || ar == wsub(0, 10) { pr_a = 0; px_gone(0); }
    if ar != apid { return pr_done(); }
    pr_want(120, imp_px_state(pr_h), 1);
    let later = pr_mem + 33792;
    pr_later(later);
    // Native negative control: deliberately omit resolution. The real owner
    // tracker skips X and admits this stale record, proving the gate is live.
    exec_par_full(0); exec_par_own(1);
    pr_want(601, exec_par_commit(later, 312, imp_env), IfRes.Ok);
    exec_par_own(0);
    pr_want(602, state_sload(pr_addr, pr_z, pr_read), IfRes.Ok);
    pr_want(603, load8(pr_read + 31), 1);
    pr_word(pr_value, 0);
    pr_want(604, state_sstore(pr_addr, pr_z, pr_value), IfRes.Ok);
    imp_po_resolve(0);                 // REAL production resolution, no fake map
    pr_want(301, px_oread(PxKind.RSlot, pr_addr, pr_x, 1, 0), 1);
    exec_par_full(0); exec_par_own(1);
    pr_want(302, exec_par_commit(later, 312, imp_env), IfRes.Invalid);
    exec_par_own(0);
    pr_want(121, state_sload(pr_addr, pr_z, pr_read), IfRes.Ok);
    pr_want(303, load8(pr_read + 31), 0);

    // Same production resolver for a late write with no record.
    imp_po_clear(); imp_po_push(imp_pa_g);
    store64(pr_h + 16, 1); store64(pr_h, (imp_pa_gen << 8) | 2);
    imp_po_resolve(0);
    pr_want(401, imp_po_tn[0], 1); pr_want(402, imp_pon, 0);
    imp_po_clear(); imp_po_push(imp_pa_g);
    store64(pr_h + 16, 0);
    imp_po_resolve(0);
    pr_want(403, imp_po_tn[0], 0);
    // Queue overflow must fail closed, not silently permit owner skips.
    imp_pon = IMP_PO_MAX;
    exec_par_own(1);
    imp_po_push(imp_pa_g);
    pr_want(501, imp_pon, IMP_PO_MAX);
    pr_want(502, px_oon, 0); pr_want(503, px_ow, 0);
    exec_par_own(1); pr_want(504, px_ow, 0);
    imp_po_clear();
    return pr_done();
}

// Test-local raw pointers, shared-map synchronization and fixture bookkeeping
// are not production proofs. All reviewed production helpers remain unchanged.
@legacy;
