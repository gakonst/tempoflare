// gen0 unit test driver (tests/gen0/run.sh): runs tests/gen0/ghost6.tl's
// module (prefix tlg6) over the stub node (stub.tl): six ghosts, each its
// own word (the returned words 1, 2, 3, 4 and e), the hooked fifth's host
// at its write (kind 10) before the balance's write (2), the sixth the
// event's when and data, and the hook's failure the call's, with no write
// and no log.

const ghost6 = 1;
var np_out_len: u64;
var t_out: [u8; 256];
var t_in: [u8; 256];
var t_z: [u8; 32];
var t_h_v: u64;
var t_h_fail: u64;
// the logs np_emit got: topic count and data word 0's low byte, per log
var t_lg: [u64; 32];
var t_nl: u64;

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

fn hd_put64be(p: u64, v: u64) -> u64 {
    let i = 0;
    while i < 8 fuel 8 {
        store8(p + i, (v >> (56 - 8 * i)) & 255);
        i = i + 1;
    }
    return 0;
}

fn np_emit(a20: u64, ntop: u64, topics: u64, data: u64, n: u64) -> PcStatus {
    if t_nl >= 16 {
        return PcStatus(95);
    }
    t_lg[2 * t_nl] = ntop;
    t_lg[2 * t_nl + 1] = load8(data + 31);
    t_nl = t_nl + 1;
    return PcStatus.Ok;
}

// The low byte of word v.
fn t_lo(v: u64) -> u64 {
    let b = arena_alloc(32);
    w_to_be(b, 0, v);
    return load8(b + 31);
}

fn t_h(v: u64) -> PcStatus {
    t_event(10, bufaddr(t_z), bufaddr(t_z));
    t_h_v = t_lo(v);
    if t_h_fail {
        return PcStatus(81);
    }
    return PcStatus.Ok;
}

// set(v) from caller 0x0a
fn t_call(v: u64) -> u64 {
    let p = bufaddr(t_in);
    hd_zero(p, 68);
    store8(p, 0x66);
    store8(p + 1, 0x66);
    store8(p + 2, 0x66);
    store8(p + 3, 0x66);
    store8(p + 35, v);
    hd_zero(bufaddr(t_out), 160);
    np_out_len = 7;
    t_nt = 0;
    t_nl = 0;
    t_h_v = 0;
    let c = arena_alloc(20);
    hd_zero(c, 20);
    store8(c + 19, 0x0a);
    return tlg6_abi(c, p, 36);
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

// returned word k's low byte
fn t_ret(k: u64) -> u64 {
    return load8(bufaddr(t_out) + 32 * k + 31);
}

fn main() -> u64 {
    w_init();
    // v 7: e 0, no log; the hook at h's write, then the balance's
    t_want(1, t_call(7), PcStatus.Ok);
    t_want(2, t_kinds(), 0xa2);
    t_want(3, t_h_v, 7);
    t_want(4, np_out_len, 160);
    t_want(5, t_ret(0), 1);
    t_want(6, t_ret(1), 2);
    t_want(7, t_ret(2), 3);
    t_want(8, t_ret(3), 4);
    t_want(9, t_ret(4), 0);
    t_want(10, t_nl, 0);
    // v 5: e 1, logged as the data word
    t_want(20, t_call(5), PcStatus.Ok);
    t_want(21, t_h_v, 5);
    t_want(22, t_ret(4), 1);
    t_want(23, t_ret(3), 4);
    t_want(24, t_nl, 1);
    t_want(25, t_lg[0], 2);
    t_want(26, t_lg[1], 1);
    // the hook's failure: no write, no log
    t_h_fail = 1;
    t_want(30, t_call(5), 81);
    t_want(31, t_kinds(), 0xa);
    t_want(32, t_nl, 0);
    t_h_fail = 0;
    exit(t_fail);
    return t_fail;
}
