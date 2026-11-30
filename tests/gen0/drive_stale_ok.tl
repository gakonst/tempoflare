// gen0 unit test driver (tests/gen0/run.sh): runs tests/gen0/stale_ok.tl's
// module (prefix tls) over the stub node, counting metered sloads: check's
// read of tag at a new key loads the word again even when the key is equal
// (#677), same's two reads at one key load it once.

fn t_call(f: u64, x: u64, y: u64) -> u64 {
    let a = tls_nw() + 128;
    lr_set(a, x, 0, 0, 0);
    lr_set(a + 32, y, 0, 0, 0);
    tls_m = 1;
    tls_err = PcStatus.Ok;
    tls_pl = 0;
    tls_pd = 0;
    if f == 0 {
        tls_check(a);
    } else {
        tls_same(a);
    }
    tls_pflush();
    tls_m = 0;
    tls_pl = 0;
    return tls_err;
}

fn main() -> u64 {
    w_init();
    tls_do_set(1, 1, 0);
    tls_do_set(2, 1, 0);
    t_sl = 0;
    // a == b: typ[1], then tag[1] loaded again
    t_want(1, t_call(0, 1, 1), PcStatus.Ok);
    t_want(2, t_sl, 2);
    t_sl = 0;
    // a != b: typ[1], tag[2]
    t_want(3, t_call(0, 1, 2), PcStatus.Ok);
    t_want(4, t_sl, 2);
    t_sl = 0;
    // one key: the word once
    t_want(5, t_call(1, 1, 0), PcStatus.Ok);
    t_want(6, t_sl, 1);
    exit(t_fail);
    return t_fail;
}
