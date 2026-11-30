// gen0 unit test driver (tests/gen0/run.sh): runs tests/gen0/hook2.tl's
// module (prefix tlh2) over the stub node (stub.tl): both hooks of one op
// run, each at its ghost's write (kinds 10 old, 11 new) between the
// cell's read (1) and its write (2), and the first one's failure stops
// the second and the write.

const hook2 = 1;
var np_out_len: u64;
var t_out: [u8; 256];
var t_in: [u8; 256];
var t_caller: [u8; 20];
var t_old_v: u64;
var t_new_v: u64;
var t_old_fail: u64;
var t_new_fail: u64;
var t_z: [u8; 32];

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

fn t_rest(c20: u64, inp: u64, n: u64, sel: u64) -> PcStatus {
    return PcStatus(94);
}

// The low byte of word v.
fn t_lo(v: u64) -> u64 {
    let b = arena_alloc(32);
    w_to_be(b, 0, v);
    return load8(b + 31);
}

fn t_old(v: u64) -> PcStatus {
    t_event(10, bufaddr(t_caller), bufaddr(t_z));
    t_old_v = t_lo(v);
    if t_old_fail {
        return PcStatus(81);
    }
    return PcStatus.Ok;
}

fn t_new(v: u64) -> PcStatus {
    t_event(11, bufaddr(t_caller), bufaddr(t_z));
    t_new_v = t_lo(v);
    if t_new_fail {
        return PcStatus(82);
    }
    return PcStatus.Ok;
}

// set(who 0x0b, v)
fn t_call(v: u64) -> u64 {
    let p = bufaddr(t_in);
    hd_zero(p, 132);
    store8(p, 0x66);
    store8(p + 1, 0x66);
    store8(p + 2, 0x66);
    store8(p + 3, 0x66);
    store8(p + 35, 0x0b);
    store8(p + 67, v);
    np_out_len = 7;
    t_nt = 0;
    t_old_v = 0;
    t_new_v = 0;
    return tlh2_abi(bufaddr(t_caller), p, 68);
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

fn main() -> u64 {
    w_init();
    store8(bufaddr(t_caller) + 19, 0x0a);
    // both hooks run, in the op's order: read, old, new, write
    t_want(1, t_call(5), PcStatus.Ok);
    t_want(2, t_kinds(), 0x1ab2);
    t_want(3, t_old_v, 0);
    t_want(4, t_new_v, 5);
    t_want(5, np_out_len, 0);
    // the second call sees the first one's write
    t_want(10, t_call(9), PcStatus.Ok);
    t_want(11, t_kinds(), 0x1ab2);
    t_want(12, t_old_v, 5);
    t_want(13, t_new_v, 9);
    // the first hook's failure: no second hook, no write
    t_old_fail = 1;
    t_want(20, t_call(7), 81);
    t_want(21, t_kinds(), 0x1a);
    t_old_fail = 0;
    // the second's: no write
    t_new_fail = 1;
    t_want(30, t_call(7), 82);
    t_want(31, t_kinds(), 0x1ab);
    t_new_fail = 0;
    t_want(40, t_call(3), PcStatus.Ok);
    t_want(41, t_old_v, 9);
    // outside the abi call both ghosts are plain ghosts
    tlh2_err = PcStatus.Ok;
    let w = arena_alloc(32);
    tlh2_get(w, tlh2_S_seen_new, w, w);
    t_want(50, tlh2_err, PcStatus.Ok);
    t_want(51, t_lo(w), 0);
    exit(t_fail);
    return t_fail;
}
