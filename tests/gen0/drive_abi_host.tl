// gen0 unit test driver (tests/gen0/run.sh): runs tests/gen0/abi_host.tl's
// module (prefix tlu) over the stub node (stub.tl) and a stub of the abi
// helpers pc.tl gives: the group's host runs once per call, after the
// input's gas and before n < 4, np_abi_ok and the selector; a failing host
// ends the call with its status and no read; the else gets the rest.

const abi_host = 1;
var np_out_len: u64;
var t_out: [u8; 256];
var t_in: [u8; 256];
// the order of the calls: 1 input gas, 2 host, 3 np_abi_ok, 4 else, 5 nosel
var t_ord: [u64; 8];
var t_no: u64;
var t_pre_st: u64;
var t_rest_sel: u64;

fn t_mark(k: u64) -> u64 {
    if t_no < 8 {
        t_ord[t_no] = k;
    }
    t_no = t_no + 1;
    return 0;
}

fn np_use(c: u64) -> PcStatus {
    t_mark(1);
    return PcStatus.Ok;
}

fn np_input_cost(n: u64) -> u64 {
    return 0;
}

fn t_pre(c20: u64, inp: u64, n: u64) -> PcStatus {
    t_mark(2);
    return PcStatus(t_pre_st);
}

fn t_rest(c20: u64, inp: u64, n: u64, sel: u64) -> PcStatus {
    t_mark(4);
    t_rest_sel = sel;
    return PcStatus(91);
}

fn np_nosel() -> PcStatus {
    t_mark(5);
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
    t_mark(3);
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

fn np_arg_addr_ok(inp: u64, i: u64) -> u64 {
    return 1;
}

fn np_o() -> u64 {
    return bufaddr(t_out);
}

fn np_ret64(v: u64) -> PcStatus {
    hd_u64_32(bufaddr(t_out), v);
    np_out_len = 32;
    return PcStatus.Ok;
}

fn np_mut() -> PcStatus {
    return PcStatus.Ok;
}

// call sel with n bytes of input (the selector, then the argument word 0xa0)
fn t_call(sel: u64, n: u64) -> u64 {
    let p = bufaddr(t_in);
    hd_zero(p, 36);
    store8(p, (sel >> 24) & 255);
    store8(p + 1, (sel >> 16) & 255);
    store8(p + 2, (sel >> 8) & 255);
    store8(p + 3, sel & 255);
    store8(p + 35, 160);
    np_out_len = 0;
    t_no = 0;
    return tlu_abi(t_acct, p, n);
}

fn main() -> u64 {
    w_init();
    // bal[0xa0] = 7 (the stub's map slot: the key's bytes, 128 + 9 first)
    let k = arena_alloc(32);
    hd_zero(k, 32);
    store8(k + 31, 160);
    store8(k, 137);
    store8(bufaddr(t_vals) + 32 * t_ent(k) + 31, 7);
    // a declared selector: gas, host, np_abi_ok, then the op's one read
    t_want(1, t_call(0x70a08231, 36), PcStatus.Ok);
    t_want(2, t_no, 3);
    t_want(3, t_ord[0], 1);
    t_want(4, t_ord[1], 2);
    t_want(5, t_ord[2], 3);
    t_count(10, 1, 0, 0);
    t_want(6, np_out_len, 32);
    t_want(7, load8(bufaddr(t_out) + 31), 7);
    // an undeclared one: the else, with the selector, after the host
    t_want(20, t_call(0x12345678, 4), 91);
    t_want(21, t_no, 4);
    t_want(22, t_ord[1], 2);
    t_want(23, t_ord[3], 4);
    t_want(24, t_rest_sel, 0x12345678);
    t_count(30, 0, 0, 0);
    // a short input: the host still runs first, then n < 4
    t_want(40, t_call(0x70a08231, 3), 99);
    t_want(41, t_no, 3);
    t_want(42, t_ord[1], 2);
    t_want(43, t_ord[2], 5);
    // a failing host: its status, nothing after it, no read
    t_pre_st = PcStatus.Rev;
    t_want(50, t_call(0x70a08231, 36), PcStatus.Rev);
    t_want(51, t_no, 2);
    t_count(60, 0, 0, 0);
    t_want(52, t_call(0x70a08231, 3), PcStatus.Rev);
    t_want(53, t_no, 2);
    t_pre_st = PcStatus.Ok;
    exit(t_fail);
    return t_fail;
}
