// gen0 unit test driver (tests/gen0/run.sh): runs tests/gen0/cond.tl's
// module (prefix tlc0) over the stub node (stub.tl) and stubs of the abi
// helpers its abi_group needs, counting its metered
// sloads: the condition's read of n is the op's only read of n.

const cond = 1;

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
    return 0;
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
    // n = 0: the then-branch, one sload (the condition)
    t_want(1, tlc0_do_bump(7), PcStatus.Ok);
    t_want(2, t_sl, 1);
    t_sl = 0;
    t_want(3, t_low(2), 3);
    t_want(4, t_mlow(3, 2), 7);
    // n = 3: the else-branch keys rec and computes n + 1 from the
    // condition's word, without a second read
    t_want(5, tlc0_do_bump(9), PcStatus.Ok);
    t_want(6, t_sl, 1);
    t_sl = 0;
    t_want(7, t_low(2), 4);
    t_want(8, t_mlow(3, 3), 9);
    t_want(9, tlc0_do_bump(11), PcStatus.Ok);
    t_want(10, t_sl, 1);
    t_want(11, t_low(2), 5);
    t_want(12, t_mlow(3, 4), 11);
    exit(t_fail);
    return t_fail;
}
