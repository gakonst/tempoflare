// Static source candidate: run through tests/gen0/run.sh when compute is
// granted. Account identity, exact storage-call order, untouched bytes,
// duplicate tokens and every metered I/O failure are asserted below.
const acct_write = 1;

fn np_use(c: u64) -> PcStatus {
    return PcStatus.Ok;
}

fn np_input_cost(n: u64) -> u64 {
    return 0;
}

fn np_nosel() -> PcStatus {
    return PcStatus(99);
}

fn np_rev_empty() -> PcStatus {
    return PcStatus(98);
}

fn np_unknown_sel(sel: u64) -> PcStatus {
    return PcStatus(97);
}

fn np_uns(why: u64) -> PcStatus {
    return PcStatus(96);
}

fn np_abi_ok(g: u64, inp: u64, n: u64) -> u64 {
    return 1;
}

fn np_be(p: u64, n: u64) -> u64 {
    return 0;
}

fn t_who(last: u64) -> u64 {
    let p = arena_alloc(20);
    hd_zero(p, 20);
    store8(p + 19, last);
    return p;
}

fn t_word(who: u64, slot: u64) -> u64 {
    let k = arena_alloc(32);
    hd_u64_32(k, slot);
    return bufaddr(t_vals) + 32 * t_ent_account(who, k);
}

fn t_seed(who: u64, value: u64) -> u64 {
    let word = t_word(who, 7);
    // Every byte outside 4..11 is nonzero and must survive unchanged.
    let i = 0;
    while i < 32 fuel 32 {
        store8(word + i, 128 + i);
        i = i + 1;
    }
    hd_zero(word + 4, 8);
    store8(word + 11, value);
    return 0;
}

fn t_legacy(what: u64, who: u64, value: u64) -> u64 {
    let word = t_word(who, 7);
    let i = 0;
    while i < 32 fuel 32 {
        let want = 128 + i;
        if i >= 4 && i < 11 {
            want = 0;
        }
        if i == 11 {
            want = value;
        }
        t_want(what + i, load8(word + i), want);
        i = i + 1;
    }
    return 0;
}

fn t_binding(who: u64) -> u64 {
    let k = arena_alloc(32);
    hd_map(k, who, 20, 4);
    return bufaddr(t_vals) + 32 * t_ent(k);
}

fn t_reset() -> u64 {
    t_n = 0;
    t_sl = 0;
    t_ss = 0;
    t_gl = 0;
    t_hs = 0;
    t_nt = 0;
    t_sl_fail = 0;
    t_ss_fail = 0;
    t_gl_fail = 0;
    // Metered entry startup forgets clean cached words; no previous call
    // may have left a dirty word behind, even after an I/O failure.
    t_want(900, tlw_pd, 0);
    return 0;
}

fn t_step(what: u64, at: u64, kind: u64, acct: u64, slot: u64) -> u64 {
    t_want(what, t_trace[3 * at], kind);
    t_want(what + 1, t_trace[3 * at + 1], acct);
    t_want(what + 2, t_trace[3 * at + 2], slot);
    return 0;
}

fn main() -> u64 {
    w_init();
    store8(bufaddr(t_acct) + 19, 0x40);
    let a = t_who(0x51);
    let b = t_who(0x52);
    // Same low byte as a, different HIGH byte: storage must key all 20
    // bytes, not just the low byte that the event trace prints.
    let c = t_who(0x51);
    store8(c, 1);
    t_seed(c, 77);
    t_seed(a, 42);
    t_seed(b, 99);
    t_seed(bufaddr(t_acct), 73);
    t_want(1, tlw_do_move(a), PcStatus.Ok);
    t_want(2, t_sl, 3);
    t_want(3, t_ss, 2);
    t_want(4, t_nt, 6);
    t_step(10, 0, 1, 0x40, 0x51);
    t_step(13, 1, 1, 0x51, 7);
    t_step(16, 2, 3, 0x40, 0x51);
    t_step(19, 3, 2, 0x40, 0x51);
    t_step(22, 4, 1, 0x51, 7);
    t_step(25, 5, 2, 0x51, 7);
    t_legacy(30, a, 0);
    t_legacy(70, b, 99);
    t_legacy(110, bufaddr(t_acct), 73);
    t_legacy(400, c, 77);
    t_want(150, load8(t_binding(a) + 23), 1);
    t_want(151, load8(t_binding(a) + 31), 42);
    // Repeated token: only the already-set binding is read, no token I/O.
    let before = t_nt;
    t_want(152, tlw_do_move(a), PcStatus.Ok);
    t_want(153, t_nt, before + 1);
    t_want(154, t_sl, 4);
    t_want(155, t_ss, 2);
    t_want(156, tlw_do_move(b), PcStatus.Ok);
    t_want(157, load8(t_binding(b) + 31), 99);
    t_want(158, load8(t_binding(a) + 31), 42);
    t_legacy(160, b, 0);
    t_want(440, tlw_do_move(c), PcStatus.Ok);
    t_want(441, load8(t_binding(c) + 31), 77);
    t_want(442, load8(t_binding(a) + 31), 42);
    t_legacy(450, c, 0);
    // The keyed account may even equal the precompile account. Its
    // literal slot 7 is still distinct from its hashed binding at slot 4.
    t_want(484, tlw_do_move(bufaddr(t_acct)), PcStatus.Ok);
    t_want(485, load8(t_binding(bufaddr(t_acct)) + 31), 73);
    t_legacy(486, bufaddr(t_acct), 0);
    // Nonzero bytes across the entire uint64 catch truncation, endian and
    // offset mistakes that a one-byte policy id would not reveal.
    t_reset();
    t_seed(a, 42);
    let wide = t_word(a, 7);
    let i = 0;
    while i < 8 fuel 8 {
        store8(wide + 4 + i, 132 + i);
        i = i + 1;
    }
    t_want(700, tlw_do_move(a), PcStatus.Ok);
    i = 0;
    while i < 8 fuel 8 {
        t_want(701 + i, load8(t_binding(a) + 24 + i), 132 + i);
        i = i + 1;
    }
    t_legacy(710, a, 0);
    // Failure at each read: no later metered effects; the final read is
    // AFTER the binding store, but BEFORE any legacy write. This stub has
    // no frame journal, so inspect the already-written binding explicitly.
    let f = 1;
    while f <= 3 fuel 3 {
        t_reset();
        t_seed(a, 42);
        t_sl_fail = f;
        t_want(210 + f, tlw_do_move(a), T_IO_ERROR);
        t_want(220 + f, t_sl, f);
        if f < 3 {
            t_want(230 + f, t_ss, 0);
            t_want(240 + f, t_nt, f);
            t_want(250 + f, load8(t_binding(a) + 23), 0);
        } else {
            t_want(260, t_ss, 1);
            t_want(261, t_nt, 5);
            t_want(262, load8(t_binding(a) + 23), 1);
            t_want(263, load8(t_binding(a) + 31), 42);
        }
        t_legacy(270, a, 42);
        f = f + 1;
    }
    // Failure at the binding store must prevent even the second legacy
    // read. Failure at its store preserves the entire original word.
    f = 1;
    while f <= 2 fuel 2 {
        t_reset();
        t_seed(a, 42);
        t_ss_fail = f;
        t_want(320 + f, tlw_do_move(a), T_IO_ERROR);
        t_want(330 + f, t_ss, f);
        t_want(340 + f, t_sl, f + 1);
        t_want(350 + f, t_nt, 2 * f + 2);
        t_legacy(360, a, 42);
        f = f + 1;
    }
    // A group-load failure during the pending binding's flush must stop
    // before both the binding SSTORE and the second legacy SLOAD.
    t_reset();
    t_seed(a, 42);
    t_gl_fail = 1;
    t_want(600, tlw_do_move(a), T_IO_ERROR);
    t_want(601, t_sl, 2);
    t_want(602, t_gl, 1);
    t_want(603, t_ss, 0);
    t_want(604, t_nt, 3);
    t_want(605, load8(t_binding(a) + 23), 0);
    t_legacy(610, a, 42);
    // Failure on token one's store suppresses token two's reads/writes
    // even though the ledger body continues running with P_err set.
    t_reset();
    t_seed(a, 42);
    t_seed(b, 99);
    t_ss_fail = 1;
    t_want(750, tlw_do_move_pair(a, b), T_IO_ERROR);
    t_want(751, t_sl, 2);
    t_want(752, t_gl, 1);
    t_want(753, t_ss, 1);
    t_want(754, t_nt, 4);
    t_want(755, load8(t_binding(b) + 23), 0);
    t_legacy(760, b, 99);
    // Unmetered emission has the same keyed RMW semantics, but uses the
    // host storage helpers and makes no metered calls.
    t_reset();
    t_seed(a, 42);
    tlw_m = 0;
    let arg = tlw_nw() + 128;
    w_from_be(arg, a, 0, 20);
    t_want(500, tlw_move(arg), 0);
    t_want(501, t_sl, 0);
    t_want(502, t_ss, 0);
    t_want(503, load8(t_binding(a) + 31), 42);
    t_legacy(510, a, 0);
    // The low-level getter also permits its destination to be its key.
    t_seed(a, 42);
    w_from_be(arg, a, 0, 20);
    tlw_get(arg, tlw_S_legacy, arg, arg);
    t_want(550, load64(arg), 42);
    exit(t_fail);
    return t_fail;
}
