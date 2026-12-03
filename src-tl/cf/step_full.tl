// The full-state core's entry points (scripts/cf-full-core.sh): tf_init
// opens the cf store over the DO's SQLite and reads the snapshot import's
// and the follower's records (cf/full.tl), then hands the config to the
// ingest (CF_INGEST); tf_step dispatches each event: TICK and FETCHED to
// the ingest, RPC to the snapshot import ("#snap"), the test feeds
// ("#lines", "#mem"), tf_state, then the ingest's ig_rpc and last the RPC
// hook rpc_full (CF_RPC). Linked after the ingest and cf/full.tl: tl0
// calls only what is defined above.

@kinds("the host ABI's event kinds, compared as the numbers tf_step gets");

var cff_s_snap: [u8; 5] = "#snap";

fn cff_init(p: u64, n: u64) -> u64 {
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
    // the store: one pg_sync a step, the step machine's (cs_nosync)
    cs_nosync = 1;
    ov_reset();
    hs_on = 1;        // record the state history (src-tl/cf/hist.tl)
    cf_init();
    cfx_load();
    cfp_load();
    if cfx_ready() == 1 {
        hs_mark(cs_head_num);         // a store that recorded no history yet: from its head on
    }
    fol_start();
    fo_line(bufaddr(fc_l_c), 6);
    fo_line(bufaddr(fc_l_e), 7);
    fo_flush();
    fo_n = 0;
    tfr_boot();       // the RPC's blocks back from the pages (src-tl/cf/rpc.tl; none in norpc.tl)
    ig_init(fc_start, rv);
    ig_cfg(n);
    fc_ready = 1;
    return 0;
}

// ---- steps ----

// An RPC body "#lines\n" then vector lines (a test feed: tests/cf/full_host.mjs):
// every line through the follower, the parent saved and the step's writes
// committed, the reply its output.
fn cff_lines(len: u64) -> u64 {
    cfp_restore(TF_NONE);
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
    tfr_flush();      // the RPC's blocks of this commit (src-tl/cf/rpc.tl)
    cfp_save();
    pg_sync();
    if tf_rec_open(TF_ACT_REPLY) == 1 {
        let k = fo_n;
        tf_rec_mem(bufaddr(fo_out), k);
        tf_rec_close();
    }
    fo_n = 0;
    return 0;
}

// An RPC body "#linesd\n" then vector lines: as "#lines", but the step
// commits only when the write-back table asks (cfp_flush_due), as an ingest
// committing every few blocks does; the reply its output.
var cff_s_linesd: [u8; 8] = "#linesd\n";
fn cff_linesd(len: u64) -> u64 {
    cfp_restore(TF_NONE);
    let o = 8;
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
    if cfp_flush_due() == 1 {
        tfr_flush();
        cfp_save();
        pg_sync();
    }
    if tf_rec_open(TF_ACT_REPLY) == 1 {
        let k = fo_n;
        tf_rec_mem(bufaddr(fo_out), k);
        tf_rec_close();
    }
    fo_n = 0;
    return 0;
}

// An RPC body "#mem": where the heap's next mapping and the arena's next
// allocation would start (a memory budget's ledger).
fn cff_mem() -> u64 {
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

fn cff_step(kind: u64, len: u64) -> u64 {
    tf_out_reset();
    if len > TF_IN_CAP {
        tf_halt(3);
        return 0;
    }
    if kind == TF_EV_RPC && len >= 5 && tf_in_eq(0, bufaddr(cff_s_snap), 5) == 1 {
        cfx_step(len);
    } else if kind == TF_EV_RPC && len >= 8 && tf_in_eq(0, bufaddr(cff_s_linesd), 8) == 1 {
        cff_linesd(len);
    } else if kind == TF_EV_RPC && len >= 7 && tf_in_eq(0, bufaddr(fc_s_lines), 7) == 1 {
        cff_lines(len);
    } else if kind == TF_EV_RPC && len == 4 && tf_in_eq(0, bufaddr(fc_s_mem), 4) == 1 {
        cff_mem();
    } else if kind == TF_EV_RPC {
        if cfx_rpc(len) == 0 && ig_rpc(len) == 0 {
            rpc_full(len);
        }
    } else if kind == TF_EV_TICK {
        ig_tick(tf_now());
    } else if kind == TF_EV_FETCHED {
        ig_fetched(len, tf_now());
    }
    return tf_out_len();
}
