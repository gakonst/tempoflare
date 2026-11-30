// gen0 unit test driver (tests/gen0/run.sh): runs tests/gen0/fresh_let.tl's
// module (prefix tlf) over the stub node (stub.tl), counting its metered
// sloads: each fresh let of typ loads its word again, the other kept word
// (other's) is not.

// the word at slot k (a scalar's), low byte
fn t_low(k: u64) -> u64 {
    let s = arena_alloc(32);
    hd_u64_32(s, k);
    return load8(bufaddr(t_vals) + 32 * t_ent(s) + 31);
}

// op f metered with arguments x, y: P_err
fn t_call(f: u64, x: u64, y: u64) -> u64 {
    let a = tlf_nw() + 128;
    lr_set(a, x, 0, 0, 0);
    lr_set(a + 32, y, 0, 0, 0);
    tlf_m = 1;
    tlf_err = PcStatus.Ok;
    tlf_pl = 0;
    tlf_pd = 0;
    if f == 0 {
        tlf_check(a);
    } else {
        tlf_check2(a);
    }
    tlf_pflush();
    tlf_m = 0;
    tlf_pl = 0;
    return tlf_err;
}

fn main() -> u64 {
    w_init();
    tlf_do_set(1, 1, 0, 1);
    tlf_do_set(2, 1, 0, 1);
    t_sl = 0;
    // b == a: other, typ[1], and typ[1] again for the let; other kept
    t_want(1, t_call(0, 1, 1), PcStatus.Ok);
    t_want(2, t_sl, 3);
    t_want(3, t_low(6), 1);
    t_sl = 0;
    // b != a: other, typ[1], typ[2]
    t_want(4, t_call(0, 1, 2), PcStatus.Ok);
    t_want(5, t_sl, 3);
    t_want(6, t_low(6), 1);
    t_sl = 0;
    // the let forgets a kept word: typ[1], other, typ[1] again; other and
    // the condition's typ[1] after the let are not loaded again
    t_want(7, t_call(1, 1, 1), PcStatus.Ok);
    t_want(8, t_sl, 3);
    t_want(9, t_low(6), 1);
    t_sl = 0;
    t_want(10, t_call(1, 1, 2), PcStatus.Ok);
    t_want(11, t_sl, 3);
    t_want(12, t_low(6), 1);
    exit(t_fail);
    return t_fail;
}
