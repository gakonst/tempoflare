// tl-exec differential, tl0 side (dump.tl):
//   statedump proto FORK < test.json   GeneralStateTests file -> line protocol
//   statedump proto FORK fee < t.json  the same, Tempo-fork fees kept (dump.tl fee mode)
//   statedump run < cases.txt          line protocol -> canonical dump (tl0 EVM)
fn sd_arg_is(i: u64, a: u64, b: u64, c: u64) -> u64 {
    let n = st_argv_raw(i);     // into statetest.tl's st_arg
    return n >= 3 && st_arg[0] == a && st_arg[1] == b && st_arg[2] == c;
}

fn main() -> u64 {
    exec_init();
    er_init();
    dp_init();
    j_init();
    st_names_init();
    st_t0 = w_new();
    if argc() >= 2 && sd_arg_is(1, 'r', 'u', 'n') {
        j_read_stdin();
        let jn = j_n;
        dp_exec(mem_sl(j_ib(), JS_CAP, 0, jn), jn);
        flush();
        return 0;
    }
    if argc() < 3 || !sd_arg_is(1, 'p', 'r', 'o') {
        put_s('u', 's', 'a', 'g');
        put_s('e', ':', ' ', 's');
        put_s('t', 'a', 't', 'e');
        put_s('d', 'u', 'm', 'p');
        put_s(' ', 'p', 'r', 'o');
        put_s('t', 'o', ' ', 'F');
        put_s('O', 'R', 'K', '|');
        put_s('r', 'u', 'n', '\n');
        flush();
        return 2;
    }
    let fl = st_argv(2);
    if argc() >= 4 && sd_arg_is(3, 'f', 'e', 'e') {
        dp_fee_mode = 1;
    }
    st_t0 = w_new();
    j_read_stdin();
    let root = j_parse();
    let nt = j_len(root);
    let t = 0;
    while t < nt && t < ST_CASES fuel ST_CASES {
        let test = j_val(root, t);
        st_name = j_key(root, t);
        // post entries are keyed by the Ethereum fork; Tempo forks reuse Osaka's (else Prague's)
        let post = j_get_buf(j_get(test, K_POST), st_argb(fl), fl);
        if post == 0 {
            post = j_get(j_get(test, K_POST), K_OSAKA);
        }
        if post == 0 {
            post = j_get(j_get(test, K_POST), K_PRAGUE);
        }
        let m = j_len(post);
        let e = 0;
        while e < m && e < ST_CASES fuel ST_CASES {
            let ix = j_get(j_at(post, e), K_INDEXES);
            st_d = j_num(j_get(ix, K_DATA));
            st_g = j_num(j_get(ix, K_GAS));
            st_v = j_num(j_get(ix, K_VALUE));
            dp_emit_case(test, st_argb(fl), fl);
            e = e + 1;
        }
        t = t + 1;
    }
    flush();
    return 0;
}
