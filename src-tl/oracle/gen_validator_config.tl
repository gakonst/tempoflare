// validator_config's generator for the live driver (oracle/live.tl's
// interface; the former Rust precompiles/validator_config.rs Harness::step).
// examples/precompiles/validator_config.tl against ValidatorConfig (V1).
// After NEW and UNIVERSE: CELLS (genesis); then per step
//   - once validator_count reached GV_CAP: ENV genesis (a fresh genesis:
//     adds can outrun the universe's indices), CELLS;
//   - an op drawn by weight (add 8, update 6, status 4, status by index 4,
//     change_owner 1, set_next_full_dkg_ceremony 2, initialize 1); senders
//     mostly the owner or a live validator (v_pubkey non-zero), new
//     validators mostly free addresses, public keys 0 one time in ten,
//     inbound and outbound strings drawn apart, mostly valid ones, by-index
//     indices a quarter of the time validator_count itself, active 0, 1 or
//     2; EXTERNS2, OP, CELLS.
// UNIVERSE: the actors, then the zero address; bytes32 words 0 (the empty
// string's id), three public keys, then the ids of validator_config.rs's
// STRINGS (GV_VALID valid ones first); u64 ids 0..GV_CAP + 1 and 2^64 - 1.

const GV_CAP = 10;
const GV_NOPS = 7;
const GV_VALID = 5;
const GV_MSG_LEN = 167;

var gv_msgs: [u8; GV_MSG_LEN] = "add_validatorupdate_validatorchange_validator_statuschange_validator_status_by_indexchange_ownerset_next_full_dkg_ceremonyinitializeownervalidator_countv_pubkeygenesis";
var gv_op: [u64; GV_NOPS];
var gv_wt: [u64; GV_NOPS];
var gv_st_owner: u64;
var gv_st_count: u64;
var gv_st_reg: u64;
var gv_live: [u64; LV_MAX_U];
@capacity(LV_MAX_U, drop) var gv_nlive: u64;
var gv_free: [u64; LV_MAX_U];
@capacity(LV_MAX_U, drop) var gv_nfree: u64;
var gv_owner_b: [u8; 32];

// gv_free[lv_below(n)]: one of its first n entries (n <= LV_MAX_U).
fn gv_free_draw(n: u64) -> u64 {
    let x = lv_below(n);
    if x >= LV_MAX_U {
        lv_die(2);
        return 0;
    }
    return gv_free[x];
}

// gv_live[lv_below(n)]: one of its first n entries (n <= LV_MAX_U).
fn gv_live_draw(n: u64) -> u64 {
    let x = lv_below(n);
    if x >= LV_MAX_U {
        lv_die(2);
        return 0;
    }
    return gv_live[x];
}

@span(return, 32) fn gv_ownerw() -> u64 {
    return bufaddr(gv_owner_b);
}

@span(w, 32) @pre(n <= 32 && o <= GV_MSG_LEN) fn gv_name(w: u64, o: u64, n: u64) -> u64 {
    lv_wzero(w);
    let i = 0;
    while i < n && i < 32 fuel 32 {
        let j = o + i;
        if j >= GV_MSG_LEN {
            // past the end of gv_msgs: the old index trapped here
            lv_die(2);
            return 0;
        }
        store8(w + i, gv_msgs[j]);
        i = i + 1;
    }
    return 0;
}

fn gen_validator_config_init() -> u64 {
    gv_name(lv_rqw(0), 0, 13);
    gv_op[0] = lv_need_op_w(lv_rqw(0));
    gv_wt[0] = 8;
    gv_name(lv_rqw(0), 13, 16);
    gv_op[1] = lv_need_op_w(lv_rqw(0));
    gv_wt[1] = 6;
    gv_name(lv_rqw(0), 29, 23);
    gv_op[2] = lv_need_op_w(lv_rqw(0));
    gv_wt[2] = 4;
    gv_name(lv_rqw(0), 52, 32);
    gv_op[3] = lv_need_op_w(lv_rqw(0));
    gv_wt[3] = 4;
    gv_name(lv_rqw(0), 84, 12);
    gv_op[4] = lv_need_op_w(lv_rqw(0));
    gv_wt[4] = 1;
    gv_name(lv_rqw(0), 96, 26);
    gv_op[5] = lv_need_op_w(lv_rqw(0));
    gv_wt[5] = 2;
    gv_name(lv_rqw(0), 122, 10);
    gv_op[6] = lv_need_op_w(lv_rqw(0));
    gv_wt[6] = 1;
    gv_name(lv_rqw(0), 132, 5);
    gv_st_owner = lv_need_state_w(lv_rqw(0));
    gv_name(lv_rqw(0), 137, 15);
    gv_st_count = lv_need_state_w(lv_rqw(0));
    gv_name(lv_rqw(0), 152, 8);
    gv_st_reg = lv_need_state_w(lv_rqw(0));
    return 0;
}

fn gen_validator_config_start(seed: u64) -> u64 {
    lv_ask(T_CELLS, lv_list());
    return 0;
}

fn gv_count() -> u64 {
    lv_get(LV_X, gv_st_count, lv_zww(), lv_zww());
    if limb[LV_X * 4 + 1] != 0 || limb[LV_X * 4 + 2] != 0 || limb[LV_X * 4 + 3] != 0 {
        return U64_MAX;
    }
    return limb[LV_X * 4];
}

fn gv_addr(i: u64) -> u64 {
    return lv_addrw(i);
}

fn gv_is_zero(w: u64) -> u64 {
    return lv_wsame(w, lv_zww());
}

fn gv_any() -> u64 {
    return gv_addr(lv_below(lv_naddr));
}

// msg.sender: any address but zero (no transaction has it).
fn gv_sender() -> u64 {
    let i = 0;
    while i < 64 fuel 64 {
        let a = gv_any();
        if !gv_is_zero(a) {
            return a;
        }
        i = i + 1;
    }
    return gv_addr(0);
}

fn gv_owner_or_any() -> u64 {
    if lv_below(4) != 0 && !gv_is_zero(gv_ownerw()) {
        return gv_ownerw();
    }
    return gv_sender();
}

fn gv_live_or_any() -> u64 {
    if gv_nlive > 0 && lv_below(4) != 0 {
        return gv_addr(gv_live_draw(gv_nlive));
    }
    return gv_any();
}

fn gv_live_sender() -> u64 {
    let i = 0;
    while i < 64 fuel 64 {
        let a = gv_live_or_any();
        if !gv_is_zero(a) {
            return a;
        }
        i = i + 1;
    }
    return gv_addr(0);
}

fn gv_free_or_any() -> u64 {
    if gv_nfree > 0 && lv_below(3) != 0 {
        return gv_addr(gv_free_draw(gv_nfree));
    }
    return gv_any();
}

fn gv_pk(w: u64) -> u64 {
    lv_wzero(w);
    if lv_below(10) != 0 {
        lv_wcopy(w, lv_b32w(wadd(1, lv_below(3))));
    }
    return 0;
}

// A string's id: two times in three a valid one, else any (the empty
// string, word 0, or one of STRINGS).
fn gv_str(w: u64) -> u64 {
    let i = wadd(4, lv_below(GV_VALID));
    if lv_below(3) == 0 {
        i = lv_below(wsub(lv_nb32, 3));
        if i > 0 {
            i = wadd(i, 3);
        }
    }
    return lv_wcopy(w, lv_b32w(i));
}

fn gv_active(w: u64) -> u64 {
    let k = lv_below(4);
    let v = 1;
    if k == 0 {
        v = 0;
    } else if k == 3 {
        v = 2;
    }
    return lv_wsmall(w, v);
}

fn gen_validator_config_step(step: u64) -> u64 {
    if gv_count() >= GV_CAP {
        gv_name(lv_rqw(0), 160, 7);
        lv_wzero(lv_rqw(1));
        lv_wzero(lv_rqw(2));
        lv_wzero(lv_rqw(3));
        lv_env4();
        lv_cells();
    }
    let count = gv_count();
    lv_get(LV_X, gv_st_owner, lv_zww(), lv_zww());
    lv_wslot(gv_ownerw(), LV_X);
    // Live validators: addresses with a record (v_pubkey non-zero); free:
    // the rest.
    gv_nlive = 0;
    gv_nfree = 0;
    let i = 0;
    while i < lv_naddr && i < LV_MAX_U fuel LV_MAX_U {
        lv_get(LV_X, gv_st_reg, gv_addr(i), lv_zww());
        if (limb[LV_X * 4] | limb[LV_X * 4 + 1] | limb[LV_X * 4 + 2] | limb[LV_X * 4 + 3]) == 0 {
            if gv_nfree < LV_MAX_U {
                gv_free[gv_nfree] = i;
                gv_nfree = gv_nfree + 1;
            }
        } else {
            if gv_nlive < LV_MAX_U {
                gv_live[gv_nlive] = i;
                gv_nlive = gv_nlive + 1;
            }
        }
        i = i + 1;
    }
    let total = 0;
    i = 0;
    while i < GV_NOPS fuel GV_NOPS {
        total = wadd(total, gv_wt[i]);
        i = i + 1;
    }
    let x = lv_below(total);
    let k = 0;
    while k < GV_NOPS fuel GV_NOPS {
        if x < gv_wt[k] {
            break;
        }
        x = wsub(x, gv_wt[k]);
        k = k + 1;
    }
    if k >= GV_NOPS {
        // unreachable: the draw is below the weights' total
        lv_die(2);
        return 0;
    }
    let op = gv_op[k];
    let j = 0;
    while j < 8 fuel 8 {
        lv_wzero(lv_arg(j));
        j = j + 1;
    }
    if k == 0 {
        // add_validator(sender, new_validator, public_key, inbound, outbound,
        // active)
        lv_wcopy(lv_arg(0), gv_owner_or_any());
        if lv_below(4) == 0 {
            lv_wcopy(lv_arg(1), gv_live_or_any());
        } else {
            lv_wcopy(lv_arg(1), gv_free_or_any());
        }
        gv_pk(lv_arg(2));
        gv_str(lv_arg(3));
        gv_str(lv_arg(4));
        gv_active(lv_arg(5));
    } else if k == 1 {
        // update_validator(sender, new_validator, public_key, inbound,
        // outbound)
        lv_wcopy(lv_arg(0), gv_live_sender());
        let r = lv_below(3);
        if r == 0 {
            lv_wcopy(lv_arg(1), lv_arg(0));
        } else if r == 1 {
            lv_wcopy(lv_arg(1), gv_live_or_any());
        } else {
            lv_wcopy(lv_arg(1), gv_free_or_any());
        }
        gv_pk(lv_arg(2));
        gv_str(lv_arg(3));
        gv_str(lv_arg(4));
    } else if k == 2 {
        // change_validator_status(sender, validator, active)
        lv_wcopy(lv_arg(0), gv_owner_or_any());
        lv_wcopy(lv_arg(1), gv_live_or_any());
        gv_active(lv_arg(2));
    } else if k == 3 {
        // change_validator_status_by_index(sender, index, active)
        // Index: half the time a live one, a quarter validator_count itself
        // (the first index past the end, where a < that became <= would
        // write), else a u64 id of the universe.
        lv_wcopy(lv_arg(0), gv_owner_or_any());
        let r = lv_below(4);
        if r < 2 && count > 0 {
            lv_wsmall(lv_arg(1), lv_below(count));
        } else if r == 2 {
            lv_wsmall(lv_arg(1), count);
        } else {
            lv_wcopy(lv_arg(1), lv_polw(lv_below(lv_npol)));
        }
        gv_active(lv_arg(2));
    } else if k == 4 {
        // change_owner(sender, new_owner): mostly among the actors.
        lv_wcopy(lv_arg(0), gv_owner_or_any());
        if lv_below(8) == 0 {
            lv_wcopy(lv_arg(1), gv_any());
        } else {
            lv_wcopy(lv_arg(1), gv_addr(lv_below(lv_na)));
        }
    } else if k == 5 {
        // set_next_full_dkg_ceremony(sender, epoch)
        lv_wcopy(lv_arg(0), gv_owner_or_any());
        let r = lv_below(4);
        let e = 0;
        if r == 1 {
            e = U64_MAX;
        } else if r >= 2 {
            let v = lv_next();
            e = v >> (lv_below(64) & 63);
        }
        lv_wsmall(lv_arg(1), e);
    } else {
        // initialize(new_owner)
        lv_wcopy(lv_arg(0), gv_addr(lv_below(lv_na)));
    }
    lv_externs2(op, 0);
    lv_op(op, 0);
    lv_cells();
    return 0;
}
