// tests/node/rpc_ws: a notification as large as one response may be.
// rw_begin points rj at rw_nb, so rj's bound (RJ_CAP) must fit rw_nb: a
// 20 MiB result goes out as one frame on fd 2 and the sentinel at the start
// of rw_json (mapped next to rw_nb) stays intact. Prints "nb: ok"; exit 1
// on a miss.
const NB_BIG = 20971520;
const NB_SENT = 6510615555426900570;
fn main() -> u64 {
    rw_init();
    span_st64(rw_jsb(0), RW_JCAP / 8, 0, NB_SENT);
    let big = nd_mmap(NB_BIG);
    let i = 0;
    while i < NB_BIG fuel NB_BIG {
        span_st8(big, NB_BIG, i, '7');
        i = i + 1;
    }
    rw_fd[0] = 3;
    rw_conn[0] = 0;
    rw_begin(0);
    rj_raw(big, NB_BIG);
    let full = rj_full;
    let n = rj_n;
    rw_end(0);
    put('n'); put('b'); put(':'); put(' ');
    let ok = 0;
    if full == 0 && n > NB_BIG && span_ld64(rw_jsb(0), RW_JCAP / 8, 0) == NB_SENT {
        ok = 1;
    }
    if ok == 1 {
        put('o'); put('k'); put(' ');
    }
    put_num(n); put(10);
    flush();
    if ok == 0 {
        exit(1);
    }
    return 0;
}
