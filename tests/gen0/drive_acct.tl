// gen0 unit test driver (tests/gen0/run.sh): runs tests/gen0/acct.tl's
// module (prefix tla) over the stub node (stub.tl): the account cell reads
// its packed field from slot 7 of the account its key names, metered.

const acct = 1;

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

// the stub's word at slot k, v at its byte b (big-endian index)
fn t_set(who: u64, k: u64, b: u64, v: u64) -> u64 {
    let s = arena_alloc(32);
    hd_u64_32(s, k);
    let e = bufaddr(t_vals) + 32 * t_ent_account(who, s);
    hd_zero(e, 32);
    store8(e + b, v);
    return 0;
}

fn t_low(k: u64) -> u64 {
    let s = arena_alloc(32);
    hd_u64_32(s, k);
    return load8(bufaddr(t_vals) + 32 * t_ent(s) + 31);
}

fn main() -> u64 {
    w_init();
    // the account 0x00..0051
    let who = arena_alloc(20);
    hd_zero(who, 20);
    store8(who + 19, 0x51);
    // Same slot, different accounts: the read must not see t_acct's 99.
    t_set(bufaddr(t_acct), 7, 11, 99);
    t_set(who, 7, 11, 42);
    t_want(1, tla_do_copy(who), PcStatus.Ok);
    t_want(2, t_sl, 1);
    t_want(3, t_la, 0x51);
    t_want(4, t_low(2), 42);
    t_want(5, t_ss, 1);
    exit(t_fail);
    return t_fail;
}
