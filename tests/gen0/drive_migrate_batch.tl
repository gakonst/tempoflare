// Run by tests/gen0/run.sh: migrate_batch.tl generated as prefix tlm,
// compiled with rt/sys/exec/word/node/pc_lg, the generated module, unchanged
// tests/gen0/stub.tl and this driver, using the common unit-test contract.
// The ABI verdict here is deliberately stubbed: dirty addresses and the
// T9 schedule still require the REAL canonical pc_abi runtime comparison.
const migrate_batch = 1;
var np_out_len: u64;
var t_in: [u8; 512];
var t_out: [u8; 32];
var pa_data: u64;
var pa_len: u64;
var t_factory_calls: u64;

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
    let v = 0;
    let i = 0;
    while i < n fuel 8 {
        v = (v << 8) | load8(p + i);
        i = i + 1;
    }
    return v;
}

fn np_need(n: u64, k: u64) -> u64 {
    if n >= 4 + 32 * k {
        return 1;
    }
    return 0;
}

fn np_arg(inp: u64, i: u64) -> u64 {
    return inp + 4 + 32 * i;
}


fn np_mut() -> PcStatus { return PcStatus.Ok; }
fn np_rev(sel: u64) -> PcStatus { return PcStatus(95); }
fn np_o() -> u64 { return bufaddr(t_out); }
fn np_ret64(n: u64) -> PcStatus {
    hd_u64_32(bufaddr(t_out), n);
    np_out_len = 32;
    return PcStatus.Ok;
}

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


fn t_reset(a: u64, b: u64) -> u64 {
    t_n = 0; t_nt = 0; t_sl = 0; t_ss = 0; t_gl = 0;
    t_sl_fail = 0; t_ss_fail = 0; t_gl_fail = 0;
    t_code_calls = 0; t_code_fail = 0; t_factory_calls = 0;
    hd_copy(bufaddr(t_code_a), a, 20);
    hd_copy(bufaddr(t_code_b), b, 20);
    let i = 0;
    while i < 32 fuel 32 {
        store8(t_storage(a, 7) + i, 128 + i);
        store8(t_storage(b, 7) + i, 128 + i);
        // Deliberately dirty RESERVED bytes and old policy id. Only isSet
        // is zero, so a field-preserving binding store would fail below.
        store8(t_binding(a) + i, 64 + i);
        store8(t_binding(b) + i, 64 + i);
        i = i + 1;
    }
    hd_zero(t_storage(a, 7) + 4, 8);
    hd_zero(t_storage(b, 7) + 4, 8);
    store8(t_storage(a, 7) + 11, 42);
    store8(t_storage(b, 7) + 11, 99);
    store8(t_binding(a) + 23, 0);
    store8(t_binding(b) + 23, 0);
    return 0;
}

// Populate the actual ABI address[] from five full 20-byte addresses.
// n=0 is an empty array; no fake host length or ghost host count.
fn t_call(n: u64, a: u64, b: u64, c: u64, d: u64, e: u64) -> u64 {
    let p = bufaddr(t_in);
    hd_zero(p, 228);
    store8(p, 0xa7); store8(p + 1, 0x83);
    store8(p + 2, 0xdc); store8(p + 3, 0x99);
    hd_u64_32(p + 4, 32);
    hd_u64_32(p + 36, n);
    hd_copy(p + 80, a, 20); hd_copy(p + 112, b, 20);
    hd_copy(p + 144, c, 20); hd_copy(p + 176, d, 20);
    hd_copy(p + 208, e, 20);
    pa_data = p + 4; pa_len = 64 + 32 * n;
    hd_zero(bufaddr(t_out), 32); np_out_len = 0;
    return tlm_abi(bufaddr(t_acct), p, pa_len + 4);
}

fn t_bytes(what: u64, a: u64, id: u64) -> u64 {
    let i = 0;
    while i < 32 fuel 32 {
        let want = 0;
        if i == 23 { want = 1; }
        if i == 31 { want = id; }
        t_want(what + i, load8(t_binding(a) + i), want);
        want = 128 + i;
        if i >= 4 && i < 12 { want = 0; }
        t_want(what + 32 + i, load8(t_storage(a, 7) + i), want);
        i = i + 1;
    }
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
    let a = t_token(0x51); let b = t_token(0x52);
    let empty = t_token(0x53);
    let bad = t_token(0x54); store8(bad + 11, 1);
    t_reset(a, b);
    t_want(1, t_call(5, bad, empty, a, a, b), PcStatus.Ok);
    t_want(2, np_be(bufaddr(t_out) + 24, 8), 2);
    t_want(3, t_code_calls, 4);
    t_want(4, t_sl, 7); t_want(5, t_ss, 4);
    t_bytes(100, a, 42); t_bytes(200, b, 99);
    // Already bound and duplicate skips: code and binding read only.
    t_want(6, t_call(2, a, a, b, b, b), PcStatus.Ok);
    t_want(7, np_be(bufaddr(t_out) + 24, 8), 0);
    t_want(8, t_ss, 4);
    t_reset(a, b);
    t_want(9, t_call(0, a, b, b, b, b), PcStatus.Ok);
    t_want(10, np_be(bufaddr(t_out) + 24, 8), 0);
    t_want(11, t_nt, 0);
    // Exact first-token ordering, including the generic packed flush's
    // group-load call (a no-op in the real node at every fork >= T9).
    t_reset(a, b);
    t_want(12, t_call(2, a, b, b, b, b), PcStatus.Ok);
    t_step(300, 0, 4, 0x51, 0);
    t_step(303, 1, 1, 0x40, 0x51);
    t_step(306, 2, 1, 0x51, 7);
    t_step(309, 3, 3, 0x40, 0x51);
    t_step(312, 4, 2, 0x40, 0x51);
    t_step(315, 5, 1, 0x51, 7);
    t_step(318, 6, 2, 0x51, 7);
    // First account OOG, with stale true np_flag: no storage or token two.
    t_reset(a, b); t_code_fail = 1;
    t_want(20, t_call(2, a, b, b, b, b), PcStatus.Oog);
    t_want(21, t_nt, 1); t_want(22, t_factory_calls, 1);
    // Later OOG retains the stub's earlier writes: journal rollback is NOT
    // mocked as success here. The real caller must roll them back.
    t_reset(a, b); t_code_fail = 2;
    t_want(23, t_call(2, a, b, b, b, b), PcStatus.Oog);
    t_want(24, t_nt, 8); t_bytes(400, a, 42);
    let i = 1;
    while i <= 3 fuel 3 {
        t_reset(a, b); t_sl_fail = i;
        t_want(500 + i, t_call(2, a, b, b, b, b), T_IO_ERROR);
        let want = i + 1;
        if i == 3 { want = 6; }
        t_want(510 + i, t_nt, want);
        t_want(520 + i, t_code_calls, 1);
        i = i + 1;
    }
    i = 1;
    while i <= 2 fuel 2 {
        t_reset(a, b); t_ss_fail = i;
        t_want(530 + i, t_call(2, a, b, b, b, b), T_IO_ERROR);
        t_want(540 + i, t_nt, 3 + 2 * i);
        t_want(550 + i, t_code_calls, 1);
        i = i + 1;
    }
    t_reset(a, b); t_gl_fail = 1;
    t_want(560, t_call(2, a, b, b, b, b), T_IO_ERROR);
    t_want(561, t_nt, 4); t_want(562, t_code_calls, 1);
    // Exact dirty-padding setter counterexample: old binding word is
    // (1 << 72) | (1 << 64) | 1. Setting policy zero must leave ONLY
    // (1 << 64), not preserve the reserved bit72. Legacy remains intact.
    // Keep this separate and last: all migration trace checks above are
    // unchanged, and this setter has no eligibility/code/account reads.
    t_reset(a, b);
    hd_zero(t_binding(a), 32);
    store8(t_binding(a) + 22, 1);
    store8(t_binding(a) + 23, 1);
    store8(t_binding(a) + 31, 1);
    t_want(600, tlm_do_set_policy(a, 0), PcStatus.Ok);
    t_want(601, t_code_calls, 0);
    t_want(602, t_factory_calls, 0);
    t_want(603, t_sl, 0);
    t_want(604, t_ss, 1);
    t_want(605, t_gl, 1);
    t_want(606, t_nt, 2);
    t_step(607, 0, 3, 0x40, 0x51);
    t_step(610, 1, 2, 0x40, 0x51);
    i = 0;
    while i < 32 fuel 32 {
        let want = 0;
        if i == 23 { want = 1; }
        t_want(620 + i, load8(t_binding(a) + i), want);
        want = 128 + i;
        if i >= 4 && i < 11 { want = 0; }
        if i == 11 { want = 42; }
        t_want(660 + i, load8(t_storage(a, 7) + i), want);
        i = i + 1;
    }
    exit(t_fail);
    return t_fail;
}
