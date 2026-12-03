// The block ingest's test core (scripts/cf-ingest-core.sh): src-tl/cf/ingest.tl
// over tempolang's stateless follower with no witness and no state store,
// so a block's header, body, transactions root, senders and finalization
// certificate are checked and its execution is not (exec and state na).
// The full-state core links ingest.tl over the cf store instead. Here: the
// embedder's hooks with no store, and the step machine.

@kinds("the host ABI's event kinds, compared as the numbers tf_step gets");

var cs_head_num: u64;                  // no store: nothing committed

fn cfx_ready() -> u64 {
    return 1;
}

fn cfp_restore(num: u64) -> u64 {
    return 0;
}

fn cfp_save() -> u64 {
    return 0;
}

fn cfp_flush_due() -> u64 {
    return 0;
}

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
    fol_start();
    ig_init(fc_start, rv);
    ig_cfg(n);
    fc_ready = 1;
    return 0;
}

fn tfs_step(kind: u64, len: u64) -> u64 {
    tf_out_reset();
    if len > TF_IN_CAP {
        tf_halt(3);
        return 0;
    }
    if kind == TF_EV_RPC {
        ig_rpc(len);
    } else if kind == TF_EV_TICK {
        ig_tick(tf_now());
    } else if kind == TF_EV_FETCHED {
        ig_fetched(len, tf_now());
    }
    return tf_out_len();
}
