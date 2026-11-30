// current_committee's generator for the live driver (oracle/live.tl's
// interface). examples/precompiles/current_committee.tl against
// CurrentCommittee (TIP-1070). After NEW and UNIVERSE: CELLS (genesis);
// then per step set_committee_members with a sender that is the zero
// address (the system) half the time, else an actor; an epoch at the edges
// (0, the current one, one past it, 2^64 - 1, a universe id or a random
// u64); a committee id of the universe; EXTERNS2, OP, CELLS.
// UNIVERSE: the actors, then the zero address; bytes32 words the ids of
// current_committee.rs's LISTS (0, the empty list, first); u64 ids epochs.

const GC_MSG_LEN = 26;

var gc_msgs: [u8; GC_MSG_LEN] = "set_committee_membersepoch";
var gc_set: u64;
var gc_st_epoch: u64;

@span(w, 32) fn gc_name(w: u64, o: u64, n: u64) -> u64 {
    if n > 32 || o > GC_MSG_LEN {
        lv_die(2);
    }
    lv_wzero(w);
    let i = 0;
    while i < n fuel 32 {
        let k = o + i;
        if k >= GC_MSG_LEN {
            lv_die(2);
        }
        lv_st8(w, i, gc_msgs[k]);
        i = i + 1;
    }
    return 0;
}

fn gen_current_committee_init() -> u64 {
    gc_name(lv_rqw(0), 0, 21);
    gc_set = lv_need_op_w(lv_rqw(0));
    gc_name(lv_rqw(0), 21, 5);
    gc_st_epoch = lv_need_state_w(lv_rqw(0));
    return 0;
}

fn gen_current_committee_start(seed: u64) -> u64 {
    lv_ask(T_CELLS, lv_list());
    return 0;
}

fn gen_current_committee_step(step: u64) -> u64 {
    // sender: the system (zero) half the time, else any address.
    lv_wzero(lv_arg(0));
    if lv_below(2) == 0 {
        lv_wcopy(lv_arg(0), lv_addrw(lv_below(lv_naddr)));
    }
    lv_get(LV_X, gc_st_epoch, lv_zww(), lv_zww());
    let cur = limb[LV_X * 4];
    let r = lv_below(8);
    let e = 0;
    if cur < U64_MAX {
        e = cur + 1;
    }
    if r == 0 {
        e = 0;
    } else if r == 1 {
        e = cur;
    } else if r == 2 {
        e = U64_MAX;
    } else if r == 3 {
        e = load64(lv_polw(lv_below(lv_npol)));
    } else if r == 4 {
        e = lv_next() >> (lv_below(64) % 64);
    }
    lv_wsmall(lv_arg(1), e);
    lv_wcopy(lv_arg(2), lv_b32w(lv_below(lv_nb32)));
    lv_externs2(gc_set, 0);
    lv_op(gc_set, 0);
    lv_cells();
    return 0;
}
