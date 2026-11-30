// gen0 unit test driver (tests/gen0/run.sh): runs tests/gen0/revert_let.tl's
// module (prefix tlj) behind its abi: a revert declared (let NAME) returns
// that let's value at its require as the error's argument word.

const revert_let = 1;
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

fn np_abi_ok(g: u64, inp: u64, n: u64) -> u64 {
    return 1;
}

fn np_arg_uint_ok(inp: u64, i: u64, w: u64) -> u64 {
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

fn np_ret64(v: u64) -> PcStatus {
    hd_zero(bufaddr(t_out), 32);
    hd_u64_32(bufaddr(t_out), v);
    np_out_len = 32;
    return PcStatus.Ok;
}

// pc.tl's: the selector as the output, PcStatus.Rev
fn np_rev(sel: u64) -> PcStatus {
    np_out_len = 4;
    store8(np_o(), (sel >> 24) & 255);
    store8(np_o() + 1, (sel >> 16) & 255);
    store8(np_o() + 2, (sel >> 8) & 255);
    store8(np_o() + 3, sel & 255);
    return PcStatus.Rev;
}

fn t_call(x: u64) -> u64 {
    let p = bufaddr(t_in);
    hd_zero(p, 36);
    store8(p, 0x0b);
    store8(p + 1, 0xad);
    store8(p + 2, 0xf0);
    store8(p + 3, 0x0d);
    hd_u64_32(p + 4, x);
    hd_zero(bufaddr(t_out), 64);
    np_out_len = 0;
    return tlj_abi(bufaddr(t_acct), p, 36);
}

// the revert's argument word: its low 8 bytes, and whether the rest is zero
fn t_arg() -> u64 {
    return np_be(bufaddr(t_out) + 28, 8);
}

fn t_high0() -> u64 {
    let i = 4;
    while i < 28 fuel 32 {
        if load8(bufaddr(t_out) + i) != 0 {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

fn main() -> u64 {
    w_init();
    // passes: out = x + 7
    t_want(1, t_call(5), PcStatus.Ok);
    t_want(2, np_out_len, 32);
    t_want(3, np_be(bufaddr(t_out) + 24, 8), 12);
    // TooBig(x + 7): the let before its require
    t_want(4, t_call(150), PcStatus.Rev);
    t_want(5, np_out_len, 36);
    t_want(6, np_be(bufaddr(t_out), 4), 0xaabbccdd);
    t_want(7, t_arg(), 157);
    t_want(8, t_high0(), 1);
    // Odd(x * 2): the let in its require's branch
    t_want(9, t_call(60), PcStatus.Rev);
    t_want(10, np_out_len, 36);
    t_want(11, np_be(bufaddr(t_out), 4), 0x11223344);
    t_want(12, t_arg(), 120);
    t_want(13, t_high0(), 1);
    // a later TooBig carries its own value, not a stale one
    t_want(14, t_call(99), PcStatus.Ok);
    t_want(15, t_call(101), PcStatus.Rev);
    t_want(16, t_arg(), 108);
    exit(t_fail);
    return t_fail;
}
