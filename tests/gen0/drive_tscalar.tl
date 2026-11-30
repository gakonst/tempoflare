// gen0 unit test driver (tests/gen0/run.sh): runs tests/gen0/tscalar.tl's
// module (prefix tlt) over the stub node (stub.tl) and a stub of the abi
// helpers pc.tl gives (calldata words, the output buffer, reverts as codes).

const tscalar_abi = 1;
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
    return tlt_abi(c20, p, 4 + 32 * nw);
}

// transient storage: words by slot number (the low byte of the key), loads
// and stores counted
var t_tv: [u8; 1024];
var t_tl: u64;
var t_ts: u64;

@total @span(k32, 32, out32, 32) fn np_tload(a20: u64, k32: u64, out32: u64) -> PcStatus {
    if t_tl < 1000000 {
        t_tl = t_tl + 1;
    }
    hd_copy(out32, bufaddr(t_tv) + 32 * (load8(k32 + 31) & 31), 32);
    return PcStatus.Ok;
}

@total @span(k32, 32, v32, 32) fn np_tstore(a20: u64, k32: u64, v32: u64) -> PcStatus {
    if t_ts < 1000000 {
        t_ts = t_ts + 1;
    }
    hd_copy(bufaddr(t_tv) + 32 * (load8(k32 + 31) & 31), v32, 32);
    return PcStatus.Ok;
}

@total fn np_rev(sel: u64) -> PcStatus {
    return PcStatus(95);
}

fn t_tcount(what: u64, tl: u64, ts: u64) -> u64 {
    t_want(what, t_tl, tl);
    t_want(what + 1, t_ts, ts);
    t_tl = 0;
    t_ts = 0;
    return 0;
}

fn main() -> u64 {
    w_init();
    gas_tempo = Fork.T4;
    let me = arena_alloc(20);
    hd_zero(me, 20);
    store8(me + 19, 5);
    // origin (slot 6) is me; tk (slot 4) is unset
    store8(bufaddr(t_tv) + 32 * 6 + 31, 5);
    // claim: tk and origin read once each, tk written once at the end;
    // the packed word stored too
    t_want(1, t_call(me, 0x11111111, 7, 0, 1), PcStatus.Ok);
    t_tcount(10, 2, 1);
    t_count(20, 0, 1, 1);
    t_want(2, load8(bufaddr(t_tv) + 32 * 4 + 31), 5);
    // a second claim reverts on tk: no transient or packed store
    t_want(3, t_call(me, 0x11111111, 8, 0, 1) != PcStatus.Ok, 1);
    t_tcount(30, 1, 0);
    t_count(40, 0, 0, 0);
    // a new transaction (transient storage cleared), origin another
    // account: claim by me reverts NotOrigin before any write
    hd_zero(bufaddr(t_tv), 1024);
    store8(bufaddr(t_tv) + 32 * 6 + 31, 9);
    t_want(4, t_call(me, 0x11111111, 7, 0, 1) != PcStatus.Ok, 1);
    t_tcount(50, 2, 0);
    t_count(60, 0, 0, 0);
    // the origin claims: its own packed word stored, tk = 9
    let o = arena_alloc(20);
    hd_zero(o, 20);
    store8(o + 19, 9);
    t_want(5, t_call(o, 0x11111111, 3, 0, 1), PcStatus.Ok);
    t_tcount(70, 2, 1);
    t_count(80, 0, 1, 1);
    t_want(6, load8(bufaddr(t_tv) + 32 * 4 + 31), 9);
    exit(t_fail);
    return t_fail;
}
