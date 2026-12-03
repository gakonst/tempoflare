// The Chain DO core's entry points (tf_init, tf_step through
// src-tl/cf/follow_wasm.tl): the config, then each event to the planner
// (src-tl/cf/plan.tl) or, for the test feeds of tests/cf/follow_host.mjs,
// straight to the follower. After plan.tl, which calls follow.tl's line
// feed: tl0 calls only what is defined above.

@kinds("the host ABI's event kinds, compared as the numbers tf_step gets");

fn tfs_init(p: u64, n: u64) -> u64 {
    if n > TF_IN_CAP {
        tf_halt(3);
        return 1;
    }
    tf_out_reset();
    fo_n = 0;
    fo_lost = 0;
    fc_rpcn = 0;
    let v = tf_cfg_find(n, bufaddr(fc_s_rpc), 3);
    if v != TF_NONE {
        let e = tf_cfg_end(v, n);
        let k = 0;
        while k < TF_URL_CAP fuel TF_URL_CAP {
            let o = wadd(v, k);
            if o >= e {
                break;
            }
            fc_rpc[k] = tf_in8(o);
            k = k + 1;
        }
        fc_rpcn = k;
    }
    fc_start = tf_cfg_num(n, bufaddr(fc_s_start), 5, 0);
    tf_rand(bufaddr(fc_r8), 8);
    let rv = 0;
    let ri = 0;
    while ri < 5 fuel 5 {
        rv = wadd(wmul(rv, 256), fc_r8[ri]);
        ri = ri + 1;
    }
    dq_init(fc_start, rv);
    // poll_ms=: the head poll's period once caught up (a window per poll)
    let pm = tf_cfg_num(n, bufaddr(fc_s_poll), 7, 0);
    if pm >= 50 && pm <= 600000 {
        dq_idle_ns = wmul(pm, 1000000);
    }
    fol_start();
    fo_line(bufaddr(fc_l_c), 6);
    fo_line(bufaddr(fc_l_e), 7);
    tfr_boot();
    fo_flush();
    fc_ready = 1;
    return 0;
}

// ---- steps ----

// An RPC body "#lines\n" then vector lines (a test feed: tests/cf/follow_host.mjs
// --lines): every line through the follower, the reply its output.
fn fs_lines(len: u64) -> u64 {
    let o = 7;
    let it = 0;
    while o < len && it < TF_IN_CAP fuel TF_IN_CAP {
        it = it + 1;
        let e = tf_cfg_end(o, len);
        if e > o {
            fo_line_in(o, e - o);
        }
        o = wadd(e, 1);
    }
    fo_flush();
    dq_lines_end();
    if tf_rec_open(TF_ACT_REPLY) == 1 {
        let k = fo_n;
        tf_rec_mem(bufaddr(fo_out), k);
        tf_rec_close();
    }
    fo_n = 0;
    return 0;
}

// An RPC body "#mem": where the heap's next mapping and the arena's next
// allocation would start (tests/cf/follow_host.mjs --mem, a memory budget's ledger).
fn fs_mem() -> u64 {
    let h = mmap(4096);
    let a = rt_alloc(8);
    if tf_rec_open(TF_ACT_REPLY) == 1 {
        tf_rec_dec(h);
        tf_rec_u8(' ');
        tf_rec_dec(a);
        tf_rec_close();
    }
    return 0;
}

fn tfs_step(kind: u64, len: u64) -> u64 {
    tf_out_reset();
    if len > TF_IN_CAP {
        tf_halt(3);
        return 0;
    }
    if kind == TF_EV_RPC && len >= 7 && tf_in_eq(0, bufaddr(fc_s_lines), 7) == 1 {
        fs_lines(len);
    } else if kind == TF_EV_RPC && len == 4 && tf_in_eq(0, bufaddr(fc_s_mem), 4) == 1 {
        fs_mem();
    } else if kind == TF_EV_RPC {
        dq_rpc(len);
    } else if kind == TF_EV_TICK {
        dq_tick(tf_now());
    } else if kind == TF_EV_FETCHED {
        dq_fetched(len, tf_now());
    }
    return tf_out_len();
}
