// storage_credits's generator for the live driver (oracle/live.tl's
// interface). examples/precompiles/storage_credits.tl against StorageCredits
// and the TIP-1060 SSTORE hook (oracle/src/precompiles/storage_credits.rs).
// After NEW and UNIVERSE: CELLS (genesis); then per step
//   - one step in 50: ENV feectx (the fee payer, with or without the
//     keychain fee key, one time in eight no fee token), CELLS;
//   - one in 60: ENV credits (a persistent balance at 0, 1, 2^64 - 2 or
//     2^64 - 1, so the saturating mint is reached), CELLS;
//   - one in 80: ENV pending (pending refunds at 2^64 - 2 or 2^64 - 1),
//     CELLS;
//   - one in 40: ENV endtx (the transient words clear), CELLS;
//   - an op drawn by weight (set_mode 3, set_budget 3, end_budget 1,
//     sstore_clear 6, sstore_create 6) over mostly the actors; sstore_clear
//     on the fee token or the keychain mostly picks their non-creditable
//     kind of slot. EXTERNS2, OP, CELLS.
// UNIVERSE (storage_credits.rs): actors 0..3, the precompile, the fee token,
// the keychain; slots 0, 1, 0x33, the fee balance slots of actors 0..3
// (words 3..6), their keychain limit slots (words 7..10).

const GS_NOPS = 5;
const GS_MSG_LEN = 78;

var gs_msgs: [u8; GS_MSG_LEN] = "set_modeset_budgetend_budgetsstore_clearsstore_createfeectxcreditspendingendtx";
var gs_op: [u64; GS_NOPS];
var gs_wt: [u64; GS_NOPS];

@span(w, 32) fn gs_name(w: u64, o: u64, n: u64) -> u64 {
    if n > 32 || o > GS_MSG_LEN {
        lv_die(2);
    }
    lv_wzero(w);
    let i = 0;
    while i < n fuel 32 {
        let k = o + i;
        if k >= GS_MSG_LEN {
            lv_die(2);
        }
        lv_st8(w, i, gs_msgs[k]);
        i = i + 1;
    }
    return 0;
}

fn gen_storage_credits_init() -> u64 {
    gs_name(lv_rqw(0), 0, 8);
    gs_op[0] = lv_need_op_w(lv_rqw(0));
    gs_wt[0] = 3;
    gs_name(lv_rqw(0), 8, 10);
    gs_op[1] = lv_need_op_w(lv_rqw(0));
    gs_wt[1] = 3;
    gs_name(lv_rqw(0), 18, 10);
    gs_op[2] = lv_need_op_w(lv_rqw(0));
    gs_wt[2] = 1;
    gs_name(lv_rqw(0), 28, 12);
    gs_op[3] = lv_need_op_w(lv_rqw(0));
    gs_wt[3] = 6;
    gs_name(lv_rqw(0), 40, 13);
    gs_op[4] = lv_need_op_w(lv_rqw(0));
    gs_wt[4] = 6;
    return 0;
}

fn gen_storage_credits_start(seed: u64) -> u64 {
    lv_ask(T_CELLS, lv_list());
    return 0;
}

fn gs_addr(i: u64) -> u64 {
    return lv_addrw(i);
}

// An account: an actor mostly, else any address of the universe.
fn gs_who() -> u64 {
    if lv_below(6) == 0 {
        return gs_addr(lv_below(lv_naddr));
    }
    return gs_addr(lv_below(lv_na));
}

// ENV kind (gs_msgs[o..o + n]) a b c, then CELLS.
fn gs_env(o: u64, n: u64, a: u64, b: u64, c: u64) -> u64 {
    gs_name(lv_rqw(0), o, n);
    lv_wcopy(lv_rqw(1), a);
    lv_wsmall(lv_rqw(2), b);
    lv_wsmall(lv_rqw(3), c);
    lv_env4();
    lv_cells();
    return 0;
}

fn gen_storage_credits_step(step: u64) -> u64 {
    if lv_below(50) == 0 {
        gs_env(53, 6, gs_addr(lv_below(lv_na)), lv_below(2), lv_below(8) == 0);
    }
    if lv_below(60) == 0 {
        let r = lv_below(4);
        let v = U64_MAX - lv_below(2);
        if r == 0 {
            v = 0;
        } else if r == 1 {
            v = 1;
        }
        gs_env(59, 7, gs_who(), v, 0);
    }
    if lv_below(80) == 0 {
        gs_env(66, 7, gs_who(), U64_MAX - lv_below(2), 0);
    }
    if lv_below(40) == 0 {
        gs_env(73, 5, gs_addr(0), 0, 0);
    }
    let total = 0;
    let i = 0;
    while i < GS_NOPS fuel GS_NOPS {
        total = lv_add(total, gs_wt[i]);
        i = i + 1;
    }
    let x = lv_below(total);
    let k = 0;
    while k < GS_NOPS fuel GS_NOPS {
        if x < gs_wt[k] {
            break;
        }
        x = lv_sub(x, gs_wt[k]);
        k = k + 1;
    }
    if k >= GS_NOPS {
        lv_die(2);
    }
    lv_wzero(lv_arg(0));
    lv_wzero(lv_arg(1));
    lv_wcopy(lv_arg(0), gs_who());
    if k == 0 {
        // set_mode(sender, mode): mostly a valid mode.
        let m = lv_below(3);
        let r = lv_below(16);
        if r == 0 {
            m = 3 + lv_below(2) % 2;
        } else if r == 1 {
            m = 255;
        }
        lv_wsmall(lv_arg(1), m);
    } else if k == 1 {
        // set_budget(sender, budget): 0, 1, 2, small, or at u64's top.
        let r = lv_below(8);
        let b = 3 + lv_below(20) % 20;
        if r == 0 {
            b = 0;
        } else if r == 1 {
            b = 1;
        } else if r == 2 {
            b = 2;
        } else if r == 3 {
            b = U64_MAX;
        } else if r == 4 {
            b = U64_MAX - 1;
        }
        lv_wsmall(lv_arg(1), b);
    } else if k == 3 {
        // sstore_clear(owner, slot): the fee token and the keychain mostly
        // clear their bookkeeping slots.
        let r = lv_below(8);
        let s = lv_below(lv_nb32);
        if r == 0 {
            lv_wcopy(lv_arg(0), gs_addr(5));
            s = 3 + lv_below(4) % 4;
        } else if r == 1 {
            lv_wcopy(lv_arg(0), gs_addr(6));
            s = 7 + lv_below(4) % 4;
        }
        lv_wcopy(lv_arg(1), lv_b32w(s));
    }
    lv_externs2(gs_op[k], 0);
    lv_op(gs_op[k], 0);
    lv_cells();
    return 0;
}
