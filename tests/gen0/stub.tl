// gen0 unit test stub node (tests/gen0/run.sh): storage keyed by the full
// (20-byte account, 32-byte slot), with metered calls counted and injectable
// failures. t_ent is the original drivers' shorthand for account t_acct.

// The node's step status (node/pc.tl's PcStatus), which the generated
// module and these stubs return.
enum PcStatus { Ok, Rev, Oog, Uns, NotPc, }

var t_acct: [u8; 20];
var t_accounts: [u8; 640];
var t_keys: [u8; 1024];
var t_vals: [u8; 1024];
var t_n: u64;
var t_sl: u64;
var t_ss: u64;
var t_gl: u64;
var t_hs: u64;
// the low byte of the account the last read named
var t_la: u64;
var t_fail: u64;
// Absolute metered call ordinals to fail (0: disabled); failures have no
// storage effect. The trace records even the failing attempt.
const T_IO_ERROR = 77;
var t_sl_fail: u64;
var t_ss_fail: u64;
var t_gl_fail: u64;
var t_sa: u64;
var t_trace: [u64; 256];
var t_nt: u64;

fn t_event(kind: u64, a20: u64, k32: u64) -> u64 {
    if t_nt >= 256 / 3 {
        exit(94);
    }
    t_trace[3 * t_nt] = kind;
    t_trace[3 * t_nt + 1] = load8(a20 + 19);
    t_trace[3 * t_nt + 2] = load8(k32 + 31);
    t_nt = t_nt + 1;
    return 0;
}

fn nd_alloc(n: u64) -> u64 {
    return arena_alloc(n);
}

@total @span(a, n) @pre(n <= 1024) fn hd_zero(a: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 1024 {
        store8(a + i, 0);
        i = i + 1;
    }
    return 0;
}

@total @span(d, n, s, n) @pre(n <= 1024) fn hd_copy(d: u64, s: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 1024 {
        store8(d + i, load8(s + i));
        i = i + 1;
    }
    return 0;
}

fn hd_eq(a: u64, b: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 1024 {
        if load8(a + i) != load8(b + i) {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

@total @span(out32, 32) fn hd_u64_32(out32: u64, v: u64) -> u64 {
    hd_zero(out32, 32);
    let i = 0;
    while i < 8 fuel 8 {
        store8(out32 + 31 - i, (v >> (8 * i)) & 255);
        i = i + 1;
    }
    return 0;
}

// not keccak: the key's bytes, the slot's in the first byte
fn hd_map(out32: u64, key: u64, klen: u64, slot: u64) -> u64 {
    hd_zero(out32, 32);
    hd_copy(out32 + 32 - klen, key, klen);
    store8(out32, 128 + slot);
    return 0;
}

fn hd_map2(out32: u64, key: u64, klen: u64, base32: u64) -> u64 {
    return hd_map(out32, key, klen, load8(base32 + 31));
}

fn t_ent_account(a20: u64, k32: u64) -> u64 {
    let i = 0;
    while i < t_n fuel 32 {
        if hd_eq(bufaddr(t_accounts) + 20 * i, a20, 20) == 1 && hd_eq(bufaddr(t_keys) + 32 * i, k32, 32) == 1 {
            return i;
        }
        i = i + 1;
    }
    if t_n >= 32 {
        exit(94);
    }
    hd_copy(bufaddr(t_accounts) + 20 * t_n, a20, 20);
    hd_copy(bufaddr(t_keys) + 32 * t_n, k32, 32);
    hd_zero(bufaddr(t_vals) + 32 * t_n, 32);
    t_n = t_n + 1;
    return t_n - 1;
}

// Compatibility shorthand used by the original single-account drivers.
fn t_ent(k32: u64) -> u64 {
    return t_ent_account(bufaddr(t_acct), k32);
}

fn hd_sload(a20: u64, k32: u64, out32: u64) -> u64 {
    t_la = load8(a20 + 19);
    hd_copy(out32, bufaddr(t_vals) + 32 * t_ent_account(a20, k32), 32);
    return 0;
}

// the handler's unwarmed read (a packed word a write reads first)
fn hd_peek(a20: u64, k32: u64, out32: u64) -> u64 {
    hd_copy(out32, bufaddr(t_vals) + 32 * t_ent_account(a20, k32), 32);
    return 0;
}

fn hd_sstore(a20: u64, k32: u64, v32: u64) -> u64 {
    t_hs = t_hs + 1;
    hd_copy(bufaddr(t_vals) + 32 * t_ent_account(a20, k32), v32, 32);
    return 0;
}

fn np_sload(a20: u64, k32: u64, out32: u64) -> PcStatus {
    t_sl = t_sl + 1;
    t_event(1, a20, k32);
    if t_sl == t_sl_fail {
        return PcStatus(T_IO_ERROR);
    }
    return PcStatus(hd_sload(a20, k32, out32));
}

fn np_sstore(a20: u64, k32: u64, v32: u64) -> PcStatus {
    t_ss = t_ss + 1;
    t_sa = load8(a20 + 19);
    t_event(2, a20, k32);
    if t_ss == t_ss_fail {
        return PcStatus(T_IO_ERROR);
    }
    hd_copy(bufaddr(t_vals) + 32 * t_ent_account(a20, k32), v32, 32);
    return PcStatus.Ok;
}

fn np_group_load(a20: u64, k32: u64) -> PcStatus {
    t_gl = t_gl + 1;
    t_event(3, a20, k32);
    if t_gl == t_gl_fail {
        return PcStatus(T_IO_ERROR);
    }
    return PcStatus.Ok;
}

// gen0's whole pads (node pad ... whole) are cleared from T4: the stub is
// before T4 (as its np_group_load) unless a driver sets gas_tempo.
enum Fork {
    T0,
    T4,
}
var gas_tempo: Fork;

// exec/gas.tl's fork predicates, which the module's gates call
@expand fn tempo_at(f: Fork) -> u64 { return gas_tempo >= f; }
@expand fn tempo_before(f: Fork) -> u64 { return gas_tempo < f; }
@expand fn fork_at(have: Fork, f: Fork) -> u64 { return have >= f; }
@expand fn fork_before(have: Fork, f: Fork) -> u64 { return have < f; }

fn t_want(what: u64, got: u64, want: u64) -> u64 {
    if got != want {
        // the failing check, what it got, what it wanted
        put_num(what);
        put(32);
        put_num(got);
        put(32);
        put_num(want);
        put(10);
        flush();
        t_fail = 1;
    }
    return 0;
}

fn t_count(what: u64, sl: u64, gl: u64, ss: u64) -> u64 {
    t_want(what, t_sl, sl);
    t_want(what + 1, t_gl, gl);
    t_want(what + 2, t_ss, ss);
    t_sl = 0;
    t_gl = 0;
    t_ss = 0;
    return 0;
}

// Fallible account-code stub for input_host.tl. Full-address matching;
// a failed account load deliberately leaves a stale true flag behind.
// Generated input bindings must propagate the status, not read that flag.
var np_flag: u64;
var t_code_calls: u64;
var t_code_fail: u64;
var t_code_a: [u8; 20];
var t_code_b: [u8; 20];
var t_code_zero: [u8; 32];

fn np_acct_code(a20: u64) -> PcStatus {
    t_code_calls = t_code_calls + 1;
    t_event(4, a20, bufaddr(t_code_zero));
    if t_code_calls == t_code_fail {
        np_flag = 1;
        return PcStatus.Oog;
    }
    np_flag = hd_eq(a20, bufaddr(t_code_a), 20) || hd_eq(a20, bufaddr(t_code_b), 20);
    return PcStatus.Ok;
}
