// gen0 unit test driver (tests/gen0/run.sh): runs tests/gen0/slot_host.tl's
// module (prefix tlsh) over the stub node (stub.tl): balance and
// total_supply through the hosts t_ld and t_st (trace kinds 5 and 6) when
// metered, cap through np_sload (kind 1), the revert's after-op read
// unmetered, mint's seeded total_supply not loaded, and a host's failure the
// call's status with nothing stored.

const slot_host = 1;
var np_out_len: u64;
var t_out: [u8; 256];
var t_in: [u8; 256];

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

fn np_mut() -> PcStatus {
    return PcStatus.Ok;
}

fn np_rev(sel: u64) -> PcStatus {
    let i = 0;
    while i < 4 fuel 4 {
        store8(bufaddr(t_out) + i, (sel >> (24 - 8 * i)) & 255);
        i = i + 1;
    }
    np_out_len = 4;
    return PcStatus.Rev;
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

fn np_o() -> u64 {
    return bufaddr(t_out);
}

// a 20-byte address whose last byte is b
fn t_addr(b: u64) -> u64 {
    let p = arena_alloc(20);
    hd_zero(p, 20);
    store8(p + 19, b);
    return p;
}

// a 32-byte big-endian word holding v
fn t_word(v: u64) -> u64 {
    let p = arena_alloc(32);
    hd_u64_32(p, v);
    return p;
}

// balance[0x0b] := v, outside any call
fn t_set_bal(b: u64, v: u64) -> u64 {
    let k = arena_alloc(32);
    lr_set(k, b, 0, 0, 0);
    let sl = tlsh_slot(tlsh_S_balance, k, k);
    return hd_sstore(bufaddr(t_acct), sl, t_word(v));
}

fn t_bal(b: u64) -> u64 {
    let k = arena_alloc(32);
    lr_set(k, b, 0, 0, 0);
    let sl = tlsh_slot(tlsh_S_balance, k, k);
    let v = arena_alloc(32);
    hd_sload(bufaddr(t_acct), sl, v);
    return np_be(v + 24, 8);
}

// transfer(0x0c, amount) from caller 0x0a, through the abi
fn t_call(amount: u64) -> u64 {
    let p = bufaddr(t_in);
    hd_zero(p, 68);
    store8(p, 0xa9);
    store8(p + 1, 0x05);
    store8(p + 2, 0x9c);
    store8(p + 3, 0xbb);
    store8(p + 35, 0x0c);
    hd_put64(p + 60, amount);
    hd_zero(bufaddr(t_out), 128);
    np_out_len = 7;
    t_sl = 0;
    t_ss = 0;
    return tlsh_abi(t_addr(0x0a), p, 68);
}

fn hd_put64(p: u64, v: u64) -> u64 {
    let i = 0;
    while i < 8 fuel 8 {
        store8(p + i, (v >> (56 - 8 * i)) & 255);
        i = i + 1;
    }
    return 0;
}

// the low 8 bytes of revert data word k (after the selector)
fn t_rw(k: u64) -> u64 {
    return np_be(bufaddr(t_out) + 4 + 32 * k + 24, 8);
}

// the revert data's selector, its third word the module's address (12
// zero bytes, then t_acct's 20)
fn t_shape() -> u64 {
    let o = bufaddr(t_out);
    let ok = np_be(o, 4) == 0x832f98b5 && np_out_len == 100;
    let i = 0;
    while i < 12 fuel 12 {
        if load8(o + 68 + i) != 0 {
            ok = 0;
        }
        i = i + 1;
    }
    if hd_eq(o + 80, bufaddr(t_acct), 20) == 0 {
        ok = 0;
    }
    return ok;
}

var t_ld_fail: u64;

fn t_ld(a20: u64, k32: u64, out32: u64) -> PcStatus {
    t_event(5, a20, k32);
    if t_ld_fail {
        return PcStatus(T_IO_ERROR);
    }
    return PcStatus(hd_sload(a20, k32, out32));
}

fn t_st(a20: u64, k32: u64, v32: u64) -> PcStatus {
    t_event(6, a20, k32);
    hd_copy(bufaddr(t_vals) + 32 * t_ent_account(a20, k32), v32, 32);
    return PcStatus.Ok;
}

fn t_kinds() -> u64 {
    let v = 0;
    let i = 0;
    while i < t_nt && i < 8 fuel 8 {
        v = v * 16 + t_trace[3 * i];
        i = i + 1;
    }
    return v;
}

fn t_total() -> u64 {
    let v = arena_alloc(32);
    hd_sload(bufaddr(t_acct), t_word(8), v);
    return np_be(v + 24, 8);
}

fn main() -> u64 {
    w_init();
    hd_zero(bufaddr(t_acct), 20);
    store8(bufaddr(t_acct), 0x20);
    store8(bufaddr(t_acct) + 19, 0xcc);
    t_set_bal(0x0a, 3);
    hd_sstore(bufaddr(t_acct), t_word(13), t_word(100));
    // the abi: InsufficientBalance(3, 5, account); the op's load through t_ld
    t_nt = 0;
    t_want(1, t_call(5), PcStatus.Rev);
    t_want(2, t_shape(), 1);
    t_want(3, t_rw(0), 3);
    t_want(4, t_rw(1), 5);
    t_want(5, t_kinds(), 5);
    t_want(6, t_sl + t_ss, 0);
    // the entry moves 2: load and store from, then to, all through the hosts
    t_nt = 0;
    t_sl = 0;
    t_ss = 0;
    t_want(10, tlsh_do_transfer(t_addr(0x0a), t_addr(0x0c), t_word(2)), PcStatus.Ok);
    t_want(11, t_kinds(), 0x5656);
    t_want(12, t_sl + t_ss, 0);
    t_want(13, t_bal(0x0a), 1);
    t_want(14, t_bal(0x0c), 2);
    // mint 4 over a seeded total_supply of 5: cap loaded (np_sload), the
    // seed's total written through t_st, then the balance
    t_nt = 0;
    t_sl = 0;
    t_want(20, tlsh_do_mint(t_addr(0x0d), t_word(4), t_word(5)), PcStatus.Ok);
    t_want(21, t_kinds(), 0x1656);
    t_want(22, t_sl, 1);
    t_want(23, t_total(), 9);
    t_want(24, t_bal(0x0d), 4);
    // mint past the cap: SupplyCapExceeded, nothing stored
    t_nt = 0;
    t_want(30, tlsh_do_mint(t_addr(0x0d), t_word(101), t_word(9)), PcStatus.Rev);
    t_want(31, np_be(bufaddr(t_out), 4), 0xf58f733a);
    t_want(32, t_kinds(), 1);
    // a failed host load: the call's status, nothing stored
    t_nt = 0;
    t_ld_fail = 1;
    np_out_len = 0;
    t_want(40, tlsh_do_transfer(t_addr(0x0a), t_addr(0x0c), t_word(1)), T_IO_ERROR);
    t_want(41, t_kinds(), 5);
    t_want(42, np_out_len, 0);
    t_want(43, t_bal(0x0a), 1);
    t_ld_fail = 0;
    exit(t_fail);
    return t_fail;
}
