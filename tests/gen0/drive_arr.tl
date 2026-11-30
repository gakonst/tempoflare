// gen0 unit test driver (tests/gen0/run.sh): runs tests/gen0/arr.tl's
// module (prefix tlr) over the stub node (stub.tl): an array argument's
// elements reach the loops' bodies in order, a require in the first loop
// reverts before any write, and a malformed array reads as empty.

const arr = 1;
var np_out_len: u64;
var t_in: [u8; 512];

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

// pc_abi.tl's decoder state for the call t_add made (np_abi_ok's)
var pa_data: u64;
var pa_len: u64;

fn hd_iszero(a: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 64 {
        if load8(a + i) != 0 {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

fn np_rev(sel: u64) -> PcStatus {
    return PcStatus(sel & 255);
}

fn np_ret64(v: u64) -> PcStatus {
    return PcStatus.Ok;
}

// add(tag, [k0, k1, ...]): the selector, tag, the offset 64, the length,
// the elements (addresses whose last byte is their key); off and len as
// given, to test malformed arrays.
fn t_add(c20: u64, tag: u64, off: u64, len: u64, k0: u64, k1: u64, k2: u64, nw: u64) -> u64 {
    let p = bufaddr(t_in);
    hd_zero(p, 260);
    store8(p, 0x55);
    store8(p + 1, 0x55);
    store8(p + 2, 0x55);
    store8(p + 3, 0x55);
    hd_u64_32(p + 4, tag);
    hd_u64_32(p + 36, off);
    hd_u64_32(p + 68, len);
    hd_u64_32(p + 100, k0);
    hd_u64_32(p + 132, k1);
    hd_u64_32(p + 164, k2);
    np_out_len = 0;
    pa_data = p + 4;
    pa_len = 32 * nw;
    return tlr_abi(c20, p, 4 + 32 * nw);
}

fn t_block(c20: u64, k: u64) -> u64 {
    let p = bufaddr(t_in);
    hd_zero(p, 36);
    store8(p, 0x66);
    store8(p + 1, 0x66);
    store8(p + 2, 0x66);
    store8(p + 3, 0x66);
    hd_u64_32(p + 4, k);
    return tlr_abi(c20, p, 36);
}

// the word at slot k (a scalar's), low byte
fn t_low(k: u64) -> u64 {
    let s = arena_alloc(32);
    hd_u64_32(s, k);
    return load8(bufaddr(t_vals) + 32 * t_ent(s) + 31);
}

// the word at key a of the map at slot s, low byte
fn t_mlow(s: u64, a: u64) -> u64 {
    let k = arena_alloc(32);
    hd_zero(k, 32);
    store8(k + 31, a);
    store8(k, 128 + s);
    return load8(bufaddr(t_vals) + 32 * t_ent(k) + 31);
}

fn main() -> u64 {
    w_init();
    let me = arena_alloc(20);
    hd_zero(me, 20);
    store8(me + 19, 5);
    // two elements: each one's mem is the tag (the stub holds 8 words)
    t_want(1, t_add(me, 7, 64, 2, 1, 2, 0, 5), PcStatus.Ok);
    t_want(2, t_low(2), 1);
    t_want(3, t_mlow(4, 1), 7);
    t_want(4, t_mlow(4, 2), 7);
    // the empty array: cnt still counts
    t_want(6, t_add(me, 8, 64, 0, 0, 0, 0, 3), PcStatus.Ok);
    t_want(7, t_low(2), 2);
    // a blocked element reverts (Blocked) before any write
    t_want(8, t_block(me, 9), PcStatus.Ok);
    t_want(9, t_add(me, 9, 64, 2, 9, 1, 0, 5), 0x77);
    t_want(10, t_low(2), 2);
    t_want(11, t_mlow(4, 1), 7);
    // a length past the input reads as the empty array (in the node,
    // np_abi_ok rejects it first): no member, cnt still counts
    t_want(12, t_add(me, 9, 64, 3, 6, 7, 0, 5), PcStatus.Ok);
    t_want(13, t_low(2), 3);
    t_want(14, t_mlow(4, 6), 0);
    // too short for the offset word: the empty revert
    t_want(15, t_add(me, 9, 64, 0, 0, 0, 0, 1), 98);
    exit(t_fail);
    return t_fail;
}
