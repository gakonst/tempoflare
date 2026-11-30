// nonce's generator for the live driver (oracle/live.tl's interface; the
// former Rust precompiles/nonce.rs Harness::step). examples/precompiles/
// nonce.tl against NonceManager. After NEW and UNIVERSE: CELLS (genesis),
// TIME (T0 + seed % 4096); then per step
//   - when the ring pointer left the universe's windows (the first and last
//     GN_WINDOW of the ring's 3,000,000 slots): ENV ring_ptr (back into a
//     window, mostly the end so the next marks wrap), CELLS;
//   - one step in 64: ENV nonce (a nonce cell at 2^64 - 1 or 2^64 - 2, so
//     NonceOverflow is reached), CELLS;
//   - [TIME: the clock moves 0..20 s one step in three and jumps 200..700 s
//     one in fifty, so ring entries expire];
//   - an op: increment_nonce (a third of the time) over any address and
//     bytes32 word, else check_and_mark_expiring_nonce with a hash (0 one
//     time in 16) and valid_before at the edges of the 300 s window;
//     EXTERNS2, [WITNESS: idx, the ring pointer], OP, CELLS.
// The ENV kinds are raw-storage edits on the reference (docs/ARCHITECTURE.md, Oracle).

const GN_CAPACITY = 3000000;
const GN_WINDOW = 6;
const GN_MSG_LEN = 80;

var gn_msgs: [u8; GN_MSG_LEN] = "increment_noncecheck_and_mark_expiring_nonceexpiring_nonce_ring_ptrring_ptrnonce";
var gn_inc: u64;
var gn_mark: u64;
var gn_st_ptr: u64;

// The name word gn_msgs[o..o + n] at w.
@span(w, 32) fn gn_name(w: u64, o: u64, n: u64) -> u64 {
    if n > 32 || o > GN_MSG_LEN {
        lv_die(2);
    }
    lv_wzero(w);
    let i = 0;
    while i < n fuel 32 {
        let k = o + i;
        if k >= GN_MSG_LEN {
            lv_die(2);
        }
        lv_st8(w, i, gn_msgs[k]);
        i = i + 1;
    }
    return 0;
}

fn gen_nonce_init() -> u64 {
    gn_name(lv_rqw(0), 0, 15);
    gn_inc = lv_need_op_w(lv_rqw(0));
    gn_name(lv_rqw(0), 15, 29);
    gn_mark = lv_need_op_w(lv_rqw(0));
    gn_name(lv_rqw(0), 44, 23);
    gn_st_ptr = lv_need_state_w(lv_rqw(0));
    return 0;
}

fn gen_nonce_start(seed: u64) -> u64 {
    lv_ask(T_CELLS, lv_list());
    lv_ts = LV_T0 + seed % 4096;
    lv_time();
    return 0;
}

// The tl side's ring pointer (the reference's, after the last CELLS).
fn gn_ptr() -> u64 {
    lv_get(LV_X, gn_st_ptr, lv_zww(), lv_zww());
    if limb[LV_X * 4 + 1] != 0 || limb[LV_X * 4 + 2] != 0 || limb[LV_X * 4 + 3] != 0 {
        return GN_CAPACITY;
    }
    return limb[LV_X * 4];
}

fn gen_nonce_step(step: u64) -> u64 {
    let ptr = gn_ptr();
    if ptr >= GN_WINDOW && ptr < GN_CAPACITY - GN_WINDOW {
        let to = GN_CAPACITY - 1 - lv_below(GN_WINDOW) % GN_WINDOW;
        if lv_below(3) == 0 {
            to = lv_below(GN_WINDOW);
        }
        gn_name(lv_rqw(0), 67, 8);
        lv_wsmall(lv_rqw(1), to);
        lv_wzero(lv_rqw(2));
        lv_wzero(lv_rqw(3));
        lv_env4();
        lv_cells();
    }
    if lv_below(64) == 0 {
        let a = lv_addrw(lv_below(lv_naddr));
        let kw = lv_b32w(lv_add(1, lv_below(lv_sub(lv_nb32, 1))));
        gn_name(lv_rqw(0), 75, 5);
        lv_wcopy(lv_rqw(1), a);
        lv_wcopy(lv_rqw(2), kw);
        lv_wsmall(lv_rqw(3), U64_MAX - lv_below(2));
        lv_env4();
        lv_cells();
    }
    let ts = lv_ts;
    if lv_below(3) == 0 {
        lv_ts = lv_add(lv_ts, lv_below(21));
    }
    if lv_below(50) == 0 {
        lv_ts = lv_add(lv_add(lv_ts, 200), lv_below(501));
    }
    if lv_ts != ts {
        lv_time();
    }
    let now = lv_ts;
    if lv_below(3) == 0 {
        lv_wcopy(lv_arg(0), lv_addrw(lv_below(lv_naddr)));
        lv_wcopy(lv_arg(1), lv_b32w(lv_below(lv_nb32)));
        lv_externs2(gn_inc, 0);
        lv_op(gn_inc, 0);
        lv_cells();
        return 0;
    }
    lv_wzero(lv_arg(0));
    if lv_below(16) != 0 {
        lv_wcopy(lv_arg(0), lv_b32w(1 + lv_below(7)));
    }
    let k = lv_below(12);
    let vb = lv_add(lv_add(now, 1), lv_below(300));
    if k == 0 {
        vb = now;
    } else if k == 1 {
        vb = lv_sub(now, 1);
    } else if k == 2 {
        vb = lv_add(now, 300);
    } else if k == 3 {
        vb = lv_add(now, 301);
    } else if k == 4 {
        vb = lv_add(now, 1);
    } else if k == 5 {
        vb = U64_MAX;
    } else if k == 6 {
        vb = 0;
    } else if k == 7 {
        vb = lv_add(now, 299);
    }
    lv_wsmall(lv_arg(1), vb);
    // WITNESS: idx (the ring pointer) is the reference's.
    lv_wzero(lv_arg(2));
    lv_externs2(gn_mark, 0);
    lv_witness(gn_mark);
    lv_op(gn_mark, 0);
    lv_cells();
    return 0;
}
