// gen0 unit test driver (tests/gen0/run.sh): runs tests/gen0/revert3.tl's
// module (prefix tlr3) over the stub node (stub.tl): InsufficientBalance's
// three words (the balance read after the op, the amount, the module's
// address) from the abi's branch and from the metered entry, a failed read
// the call's status (no revert data), and a transfer that fits.

const revert3 = 1;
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
    let sl = tlr3_slot(tlr3_S_balance, k, k);
    return hd_sstore(bufaddr(t_acct), sl, t_word(v));
}

fn t_bal(b: u64) -> u64 {
    let k = arena_alloc(32);
    lr_set(k, b, 0, 0, 0);
    let sl = tlr3_slot(tlr3_S_balance, k, k);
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
    return tlr3_abi(t_addr(0x0a), p, 68);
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

fn main() -> u64 {
    w_init();
    hd_zero(bufaddr(t_acct), 20);
    store8(bufaddr(t_acct), 0x20);
    store8(bufaddr(t_acct) + 19, 0xcc);
    t_set_bal(0x0a, 3);
    // the abi: 5 > 3 reverts InsufficientBalance(3, 5, account), one metered read
    t_want(1, t_call(5), PcStatus.Rev);
    t_want(2, t_shape(), 1);
    t_want(3, t_rw(0), 3);
    t_want(4, t_rw(1), 5);
    t_want(5, t_sl, 1);
    t_want(6, t_ss, 0);
    // 2 fits: balances 1 and 2
    t_want(10, t_call(2), PcStatus.Ok);
    t_want(11, t_bal(0x0a), 1);
    t_want(12, t_bal(0x0c), 2);
    t_want(13, np_out_len, 0);
    // the metered entry: 7 > 1 reverts InsufficientBalance(1, 7, account)
    hd_zero(bufaddr(t_out), 128);
    t_sl = 0;
    t_want(20, tlr3_do_transfer(t_addr(0x0a), t_addr(0x0c), t_word(7)), PcStatus.Rev);
    t_want(21, t_shape(), 1);
    t_want(22, t_rw(0), 1);
    t_want(23, t_rw(1), 7);
    t_want(24, t_sl, 1);
    // a failed read is the call's status, not the revert
    np_out_len = 0;
    t_sl = 0;
    t_sl_fail = 1;
    t_want(30, tlr3_do_transfer(t_addr(0x0a), t_addr(0x0c), t_word(7)), T_IO_ERROR);
    t_want(31, np_out_len, 0);
    t_sl_fail = 0;
    // the entry moves 1: balances 0 and 3
    t_want(40, tlr3_do_transfer(t_addr(0x0a), t_addr(0x0c), t_word(1)), PcStatus.Ok);
    t_want(41, t_bal(0x0a), 0);
    t_want(42, t_bal(0x0c), 3);
    exit(t_fail);
    return t_fail;
}
