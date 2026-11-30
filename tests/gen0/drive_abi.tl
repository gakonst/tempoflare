// gen0 unit test driver (tests/gen0/run.sh): runs tests/gen0/packed_abi.tl's
// module (prefix tlq) over the stub node (stub.tl) and a stub of the abi
// helpers pc.tl gives (calldata words, the output buffer, reverts as codes).

const packed_abi = 1;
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
    hd_u64_32(bufaddr(t_out), v);
    np_out_len = 32;
    return PcStatus.Ok;
}

// calldata: selector sel, then words w0 and w1 (each a number, its low
// byte the value: the stub's keys are their last byte)
fn t_call(c20: u64, sel: u64, w0: u64, w1: u64, nw: u64) -> u64 {
    let p = bufaddr(t_in);
    hd_zero(p, 68);
    store8(p, (sel >> 24) & 255);
    store8(p + 1, (sel >> 16) & 255);
    store8(p + 2, (sel >> 8) & 255);
    store8(p + 3, sel & 255);
    hd_u64_32(p + 4, w0);
    hd_u64_32(p + 36, w1);
    np_out_len = 0;
    return tlq_abi(c20, p, 4 + 32 * nw);
}

fn t_outb(i: u64) -> u64 {
    return load8(bufaddr(t_out) + i);
}

fn main() -> u64 {
    w_init();
    let me = arena_alloc(20);
    hd_zero(me, 20);
    store8(me + 19, 5);
    // a write-only call stores both fields of the one word
    t_want(1, t_call(me, 0x11111111, 7, 3, 2), PcStatus.Ok);
    t_count(10, 0, 1, 1);
    // the struct getter: one sload for both fields, then the fields as
    // words (the number, the address right-aligned)
    t_want(2, t_call(me, 0x22222222, 7, 0, 1), PcStatus.Ok);
    t_count(20, 1, 0, 0);
    t_want(3, np_out_len, 64);
    t_want(4, t_outb(31), 3);
    t_want(5, t_outb(63), 5);
    t_want(6, t_outb(32), 0);
    t_want(7, t_call(me, 0x22222222, 8, 0, 1), 96);
    t_count(30, 1, 0, 0);
    // a metered entry: one sload, the struct store's group load and sstore
    let a = arena_alloc(20);
    hd_zero(a, 20);
    store8(a + 19, 9);
    t_want(8, tlq_do_credit(a, 50), PcStatus.Ok);
    t_count(40, 1, 1, 1);
    t_want(9, tlq_pl + tlq_pd + tlq_m, 0);
    // a view and a read of the packed cell: one metered sload each
    t_want(11, t_call(me, 0x33333333, 9, 0, 1), PcStatus.Ok);
    t_count(50, 1, 0, 0);
    t_want(12, t_outb(31), 50);
    t_want(13, tlq_read_bal(a), PcStatus.Ok);
    t_count(60, 1, 0, 0);
    t_want(14, tlq_rd_bal, 50);
    t_want(15, tlq_pl, 0);
    // the read's word was dropped: another read loads it again
    t_want(16, tlq_read_bal(a), PcStatus.Ok);
    t_count(70, 1, 0, 0);
    // arg k = 4: make behind a second selector, k not in the calldata
    t_want(17, t_call(me, 0x44444444, 12, 0, 1), PcStatus.Ok);
    t_count(80, 0, 1, 1);
    t_want(18, t_call(me, 0x22222222, 12, 0, 1), PcStatus.Ok);
    t_count(90, 1, 0, 0);
    t_want(19, t_outb(31), 4);
    t_want(20, t_outb(63), 5);
    // one word too few for it is the empty revert
    t_want(21, t_call(me, 0x44444444, 12, 0, 0), 98);
    exit(t_fail);
    return t_fail;
}
