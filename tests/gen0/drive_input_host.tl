// STATIC CANDIDATE: run.sh compiles/runs this only when root grants replay.
const input_host = 1;
var t_factory_calls: u64;
var t_scalar_calls: u64;
var t_reverts: u64;

fn np_use(c: u64) -> PcStatus { return PcStatus.Ok; }
fn np_input_cost(n: u64) -> u64 { return 0; }
fn np_nosel() -> PcStatus { return PcStatus(99); }
fn np_rev_empty() -> PcStatus { return PcStatus(98); }
fn np_unknown_sel(sel: u64) -> PcStatus { return PcStatus(97); }
fn np_uns(why: u64) -> PcStatus { return PcStatus(96); }
fn np_abi_ok(g: u64, inp: u64, n: u64) -> u64 { return 1; }
fn np_be(p: u64, n: u64) -> u64 { return 0; }
@total fn np_rev(sel: u64) -> PcStatus {
    if t_reverts < 1000000 {
        t_reverts = t_reverts + 1;
    }
    return PcStatus(95);
}

// Ordinary source helper, no @trusted annotation or new primitive. Like
// np_is_tip20, inspect ALL twelve prefix bytes before np_acct_code; the
// remaining eight bytes identify the token. Serialize before touching
// the result or calling account IO: k0 may alias the getter destination.
fn t_factory(k0: u64) -> PcStatus {
    t_factory_calls = t_factory_calls + 1;
    let p = arena_alloc(32);
    w_to_be(p, 0, k0);
    np_flag = 0;
    if load8(p + 12) != 0x20 || load8(p + 13) != 0xc0 {
        return PcStatus.Ok;
    }
    let i = 14;
    while i < 24 fuel 10 {
        if load8(p + i) != 0 { return PcStatus.Ok; }
        i = i + 1;
    }
    return np_acct_code(p + 12);
}

fn t_virtual(k0: u64) -> u64 {
    t_scalar_calls = t_scalar_calls + 1;
    return load64(k0) == 0x51;
}

fn t_token(last: u64) -> u64 {
    let p = arena_alloc(20);
    hd_zero(p, 20);
    store8(p, 0x20);
    store8(p + 1, 0xc0);
    store8(p + 19, last);
    return p;
}

fn t_storage(a20: u64, slot: u64) -> u64 {
    let k = arena_alloc(32);
    hd_u64_32(k, slot);
    return bufaddr(t_vals) + 32 * t_ent_account(a20, k);
}

fn t_binding(a20: u64) -> u64 {
    let k = arena_alloc(32);
    hd_map(k, a20, 20, 4);
    return bufaddr(t_vals) + 32 * t_ent(k);
}

fn t_reset() -> u64 {
    t_n = 0; t_nt = 0; t_sl = 0; t_ss = 0; t_gl = 0;
    t_sl_fail = 0; t_ss_fail = 0; t_gl_fail = 0;
    t_code_calls = 0; t_code_fail = 0; t_factory_calls = 0;
    t_reverts = 0;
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
    let a = t_token(0x51);
    let b = t_token(0x52);
    let empty = t_token(0x53);
    hd_copy(bufaddr(t_code_a), a, 20);
    hd_copy(bufaddr(t_code_b), b, 20);
    store8(t_storage(a, 7) + 11, 42);
    t_want(1, tli_do_install(a), PcStatus.Ok);
    t_want(2, t_code_calls, 1);
    t_want(3, load8(t_binding(a) + 31), 42);
    t_want(4, load8(t_binding(a) + 23), 1);
    t_want(5, load8(t_storage(a, 7) + 11), 0);
    t_want(6, t_nt, 7);
    t_step(10, 0, 4, 0x51, 0);
    t_step(13, 1, 1, 0x40, 0x51);
    t_step(16, 2, 1, 0x51, 7);
    t_step(19, 3, 3, 0x40, 0x51);
    t_step(22, 4, 2, 0x40, 0x51);
    t_step(25, 5, 1, 0x51, 7);
    t_step(28, 6, 2, 0x51, 7);
    // Prefix but no code: ordinary false, not an NP failure.
    t_reset();
    t_want(40, tli_do_install(empty), 95);
    t_want(41, t_code_calls, 1);
    t_want(42, t_reverts, 1);
    t_want(43, t_nt, 1);
    // Same low byte but distinct upper suffix: code is keyed by all
    // twenty address bytes, not the low byte printed in the trace.
    let alias = t_token(0x51);
    store8(alias + 12, 1);
    t_reset();
    t_want(44, tli_do_install(alias), 95);
    t_want(45, t_code_calls, 1);
    t_want(46, t_nt, 1);
    // Check every prefix byte, including the leading pair and last zero.
    let i = 0;
    while i < 12 fuel 12 {
        let bad = t_token(0x51);
        store8(bad + i, load8(bad + i) + 1);
        t_reset();
        t_want(50 + i, tli_do_install(bad), 95);
        t_want(70 + i, t_code_calls, 0);
        t_want(90 + i, t_nt, 0);
        i = i + 1;
    }
    // Failed code lookup is OOG, never NotToken, even with stale true flag.
    t_reset(); t_code_fail = 1;
    t_want(110, tli_do_install(a), PcStatus.Oog);
    t_want(111, t_reverts, 0);
    t_want(112, t_nt, 1);
    t_want(113, t_factory_calls, 1);
    t_want(114, tli_rev(tli_E_NotToken), PcStatus.Oog);
    t_want(115, t_reverts, 0);
    // False continuation may reach token two, but must not call its host.
    t_reset(); t_code_fail = 1;
    t_want(120, tli_do_pair(a, b), PcStatus.Oog);
    t_want(121, t_factory_calls, 1);
    t_want(122, t_nt, 1);
    // A storage failure in token one similarly suppresses token two.
    t_reset(); t_ss_fail = 1;
    t_want(130, tli_do_pair(a, b), T_IO_ERROR);
    t_want(131, t_factory_calls, 1);
    t_want(132, t_code_calls, 1);
    t_want(133, t_nt, 4);
    // Ordered pending store succeeds BEFORE the factory code lookup.
    t_reset(); t_code_fail = 1;
    t_want(140, tli_do_ordered(a), PcStatus.Oog);
    t_want(141, t_nt, 3);
    t_step(142, 0, 3, 0x40, 0x51);
    t_step(145, 1, 2, 0x40, 0x51);
    t_step(148, 2, 4, 0x51, 0);
    t_want(151, load8(t_binding(a) + 23), 1);
    t_want(152, load8(t_binding(a) + 31), 0);
    // Failure of either flush step stops BEFORE account-code lookup.
    t_reset(); t_gl_fail = 1;
    t_want(160, tli_do_ordered(a), T_IO_ERROR);
    t_want(161, t_factory_calls, 0);
    t_want(162, t_nt, 1);
    t_reset(); t_ss_fail = 1;
    t_want(163, tli_do_ordered(a), T_IO_ERROR);
    t_want(164, t_factory_calls, 0);
    t_want(165, t_nt, 2);
    // Getter d==k0 on success, ordinary false and failure. The host must
    // see the original full address, not a zeroed or overwritten key.
    let key = arena_alloc(32);
    t_reset(); tli_m = 1; tli_err = PcStatus.Ok;
    w_from_be(key, a, 0, 20);
    tli_get(key, tli_S_factory, key, key);
    t_want(170, load64(key), 1);
    t_want(171, t_code_calls, 1);
    w_from_be(key, empty, 0, 20);
    tli_get(key, tli_S_factory, key, key);
    t_want(172, load64(key), 0);
    t_code_fail = 3;
    w_from_be(key, b, 0, 20);
    tli_get(key, tli_S_factory, key, key);
    t_want(173, load64(key), 0);
    t_want(174, tli_err, PcStatus.Oog);
    w_from_be(key, a, 0, 20);
    tli_get(key, tli_S_factory, key, key);
    t_want(175, load64(key), 0);
    t_want(176, t_code_calls, 3);
    t_want(177, t_factory_calls, 3);
    tli_m = 0;
    t_reset();
    t_want(180, tli_do_scalar(a), PcStatus.Ok);
    t_want(181, t_scalar_calls, 1);
    t_want(182, load8(t_binding(a) + 31), 7);
    exit(t_fail);
    return t_fail;
}
