// validator_config_v2's generator for the live driver (oracle/live.tl's
// interface). examples/precompiles/validator_config_v2.tl against
// ValidatorConfigV2, with ValidatorConfig (V1) as the migration's source.
// After NEW and UNIVERSE: CELLS (genesis), ENV block, ENV genesis with no V1
// records, CELLS; step 0 is the empty migration (migrate_validator and
// initialize_if_migrated answer EmptyV1ValidatorSet) and then ENV genesis
// (1..6 V1 records: the session goes on with a migration), CELLS; then per step
//   - once validator_count reached GW_CAP, one step in 100 while V2 is not
//     initialized (a V1 record migration can never take stalls it) and one
//     in 400 otherwise: ENV genesis (V1 records: none one time in three,
//     else 1..6, drawn by the shim from a seed), CELLS, and with no V1
//     records (half the time after the empty migration) initialize(an
//     actor): EXTERNS2, OP, CELLS;
//   - one step in four: ENV block (the block number moves 1..3), CELLS;
//   - EXTERNS2, then an op drawn by weight, which differ before and after
//     initialization (before: migrate 10, initialize_if_migrated 3,
//     deactivate 2, each other 1; after: add 8, rotate 4, deactivate,
//     set_fee_recipient, set_ip_addresses and transfer_validator_ownership 3,
//     set_network_identity_rotation_epoch 2, each other 1). Indices mostly
//     a live record, else one past the end or a universe id; senders the
//     owner, the record's own address or anyone; public keys mostly an
//     unused good key, else any key word (0, a bad signature, a bad
//     signature format, a non-point); ingresses mostly a free valid one,
//     else any; the egress the one the ingress's entry pairs where that is
//     invalid, else a valid one (validator_config_v2.rs); migrate's index
//     mostly the next one; [WITNESS], OP, CELLS.
// UNIVERSE (validator_config_v2.rs): actors 0..7, the zero address; words 0,
// good keys 1..10, the bad-signature, bad-format and non-point keys 11..13,
// ingresses 14..26 (14..20 valid; 21, 22 valid with an invalid paired
// egress, 30 and 31; 23..26 invalid), egresses 27..31 (27..29 valid); u64
// ids 0..GW_CAP + 2 and 2^64 - 1.

const GW_CAP = 8;
const GW_NOPS = 11;
const GW_PK = 1;
const GW_GOOD = 10;
const GW_ING = 14;
const GW_ING_OK = 7;
const GW_ING_N = 13;
const GW_EGR = 27;
const GW_MSG_LEN = 328;

var gw_msgs: [u8; GW_MSG_LEN] = "initializeadd_validatortransfer_ownershipset_network_identity_rotation_epochdeactivate_validatorrotate_validatorset_fee_recipientset_ip_addressestransfer_validator_ownershipmigrate_validatorinitialize_if_migratedowneris_initvalidator_countv_liveaddr_activepubkey_indexingress_holdercfgv1_configaddr_indexgenesisblockactive_count";
var gw_op: [u64; GW_NOPS];
var gw_wt_init: [u64; GW_NOPS];
var gw_wt_mig: [u64; GW_NOPS];
var gw_st_owner: u64;
var gw_st_init: u64;
var gw_st_count: u64;
var gw_st_live: u64;
var gw_st_aactive: u64;
var gw_st_pkidx: u64;
var gw_st_holder: u64;
var gw_st_cfg: u64;
var gw_st_v1: u64;
var gw_st_aidx: u64;
var gw_owner_b: [u8; 32];

// gw_pick[lv_below(n)]: one of its first n entries (n <= LV_MAX_U).
fn gw_pick_draw(n: u64) -> u64 {
    let x = lv_below(n);
    if x >= LV_MAX_U {
        lv_die(2);
        return 0;
    }
    return gw_pick[x];
}

@span(return, 32) fn gw_ownerw() -> u64 {
    return bufaddr(gw_owner_b);
}
var gw_kw_b: [u8; 32];

@span(return, 32) fn gw_kww() -> u64 {
    return bufaddr(gw_kw_b);
}
var gw_block: u64;
var gw_pick: [u64; LV_MAX_U];

// The name word gw_msgs[o..o + n] at w (a name word holds 32 bytes: longer
// names are their first 32, as the drivers and tl-ref match them).
@span(w, 32) @pre(o <= GW_MSG_LEN) fn gw_name(w: u64, o: u64, n: u64) -> u64 {
    lv_wzero(w);
    let i = 0;
    while i < n && i < 32 fuel 32 {
        let j = o + i;
        if j >= GW_MSG_LEN {
            // past the end of gw_msgs: the old index trapped here
            lv_die(2);
            return 0;
        }
        store8(w + i, gw_msgs[j]);
        i = i + 1;
    }
    return 0;
}

fn gw_opn(k: u64, o: u64, n: u64, wi: u64, wm: u64) -> u64 {
    gw_name(lv_rqw(0), o, n);
    gw_op[k] = lv_need_op_w(lv_rqw(0));
    gw_wt_init[k] = wi;
    gw_wt_mig[k] = wm;
    return 0;
}

fn gw_st(o: u64, n: u64) -> u64 {
    gw_name(lv_rqw(0), o, n);
    return lv_need_state_w(lv_rqw(0));
}

fn gen_validator_config_v2_init() -> u64 {
    gw_opn(0, 0, 10, 1, 1);
    gw_opn(1, 10, 13, 8, 1);
    gw_opn(2, 23, 18, 1, 1);
    gw_opn(3, 41, 35, 2, 1);
    gw_opn(4, 76, 20, 3, 2);
    gw_opn(5, 96, 16, 4, 1);
    gw_opn(6, 112, 17, 3, 1);
    gw_opn(7, 129, 16, 3, 1);
    gw_opn(8, 145, 28, 3, 1);
    gw_opn(9, 173, 17, 1, 10);
    gw_opn(10, 190, 22, 1, 3);
    gw_st_owner = gw_st(212, 5);
    gw_st_init = gw_st(217, 7);
    gw_st_count = gw_st(224, 15);
    gw_st_live = gw_st(239, 6);
    gw_st_aactive = gw_st(245, 11);
    gw_st_pkidx = gw_st(256, 12);
    gw_st_holder = gw_st(268, 14);
    gw_st_cfg = gw_st(282, 3);
    gw_st_v1 = gw_st(285, 9);
    gw_st_aidx = gw_st(294, 10);
    return 0;
}

fn gw_block_env() -> u64 {
    gw_name(lv_rqw(0), 311, 5);
    lv_wsmall(lv_rqw(1), gw_block);
    lv_wzero(lv_rqw(2));
    lv_wzero(lv_rqw(3));
    lv_env4();
    lv_cells();
    return 0;
}

fn gw_genesis(n: u64) -> u64 {
    gw_name(lv_rqw(0), 304, 7);
    lv_wsmall(lv_rqw(1), n);
    lv_wsmall(lv_rqw(2), lv_next());
    lv_wzero(lv_rqw(3));
    lv_env4();
    lv_cells();
    return 0;
}

// The session opens on a V1 with no records (step 0 then migrates it).
fn gen_validator_config_v2_start(seed: u64) -> u64 {
    lv_ask(T_CELLS, lv_list());
    gw_block = 1000 + seed % 1000;
    gw_block_env();
    gw_genesis(0);
    return 0;
}

fn gw_zero_args() -> u64 {
    let j = 0;
    while j < 8 fuel 8 {
        lv_wzero(lv_arg(j));
        j = j + 1;
    }
    return 0;
}

// The empty migration (V1 has no records, V2 is fresh): migrate_validator
// and initialize_if_migrated answer EmptyV1ValidatorSet, ahead of their
// owner checks (the sender V1's owner or anyone).
fn gw_empty_migration() -> u64 {
    gw_zero_args();
    lv_wcopy(lv_arg(0), gw_nonzero());
    if lv_below(2) == 0 {
        lv_wcopy(lv_arg(0), gw_addr(0));
    }
    lv_wsmall(lv_arg(1), lv_below(2));
    lv_externs2(gw_op[0], 0);
    lv_witness(gw_op[9]);
    lv_op(gw_op[9], 0);
    lv_cells();
    gw_zero_args();
    lv_wcopy(lv_arg(0), gw_nonzero());
    if lv_below(2) == 0 {
        lv_wcopy(lv_arg(0), gw_addr(0));
    }
    lv_externs2(gw_op[0], 0);
    lv_op(gw_op[10], 0);
    lv_cells();
    return 0;
}

// The low limb of the tl side's cell (state s, key word k).
fn gw_get(s: u64, k: u64) -> u64 {
    lv_get(LV_X, s, k, lv_zww());
    if limb[LV_X * 4 + 1] != 0 || limb[LV_X * 4 + 2] != 0 || limb[LV_X * 4 + 3] != 0 {
        return U64_MAX;
    }
    return limb[LV_X * 4];
}

fn gw_getn(s: u64, n: u64) -> u64 {
    lv_wsmall(gw_kww(), n);
    return gw_get(s, gw_kww());
}

fn gw_addr(i: u64) -> u64 {
    return lv_addrw(i);
}

fn gw_word(i: u64) -> u64 {
    return lv_b32w(i);
}

fn gw_any() -> u64 {
    return gw_addr(lv_below(lv_naddr));
}

// msg.sender: never the zero address.
fn gw_nonzero() -> u64 {
    return gw_addr(lv_below(lv_na));
}

fn gw_owner_or_any() -> u64 {
    if lv_below(2) == 0 && !lv_wsame(gw_ownerw(), lv_zww()) {
        return gw_ownerw();
    }
    return gw_nonzero();
}

// The address whose addr_index is idx + 1 (the record's own), else 0.
fn gw_holder_of(idx: u64) -> u64 {
    let i = 0;
    while i < lv_naddr && i < LV_MAX_U fuel LV_MAX_U {
        let v = gw_get(gw_st_aidx, gw_addr(i));
        if v != 0 && v - 1 == idx {
            return gw_addr(i);
        }
        i = i + 1;
    }
    return lv_zww();
}

fn gw_idx_sender(idx: u64) -> u64 {
    let r = lv_below(3);
    if r == 0 && !lv_wsame(gw_ownerw(), lv_zww()) {
        return gw_ownerw();
    }
    if r == 1 {
        let a = gw_holder_of(idx);
        if !lv_wsame(a, lv_zww()) {
            return a;
        }
    }
    return gw_nonzero();
}

// A record index: mostly a live one.
fn gw_idx(count: u64) -> u64 {
    let r = lv_below(8);
    if r < 6 && count > 0 {
        let n = 0;
        let i = 0;
        while i < count && i < LV_MAX_U fuel LV_MAX_U {
            if gw_getn(gw_st_live, i) != 0 {
                if n < LV_MAX_U {
                    gw_pick[n] = i;
                    n = n + 1;
                }
            }
            i = i + 1;
        }
        if n > 0 && r < 5 {
            return gw_pick_draw(n);
        }
        return lv_below(count);
    }
    if r == 6 {
        return count;
    }
    return load64(lv_polw(lv_below(lv_npol)));
}

fn gw_pk(w: u64) -> u64 {
    if lv_below(3) != 0 {
        let n = 0;
        let i = 0;
        while i < GW_GOOD fuel 16 {
            if gw_get(gw_st_pkidx, gw_word(GW_PK + i)) == 0 {
                if n < LV_MAX_U {
                    gw_pick[n] = GW_PK + i;
                    n = n + 1;
                }
            }
            i = i + 1;
        }
        if n > 0 {
            return lv_wcopy(w, gw_word(gw_pick_draw(n)));
        }
    }
    return lv_wcopy(w, gw_word(lv_below(GW_ING)));
}

// An ingress (at w) and its egress (at e).
fn gw_endpoints(w: u64, e: u64) -> u64 {
    let k = lv_below(GW_ING_OK);
    let r = lv_below(4);
    if r < 2 {
        let n = 0;
        let i = 0;
        while i < GW_ING_OK fuel 16 {
            if gw_get(gw_st_holder, gw_word(GW_ING + i)) == 0 {
                if n < LV_MAX_U {
                    gw_pick[n] = i;
                    n = n + 1;
                }
            }
            i = i + 1;
        }
        if n > 0 {
            k = gw_pick_draw(n);
        }
    } else if r == 2 {
        k = lv_below(GW_ING_N);
    }
    lv_wcopy(w, gw_word(wadd(GW_ING, k)));
    let g = wadd(GW_EGR, lv_below(3));
    if k == GW_ING_OK {
        g = GW_EGR + 3;
    } else if k == GW_ING_OK + 1 {
        g = GW_EGR + 4;
    }
    return lv_wcopy(e, gw_word(g));
}

// A new address: mostly one with no active record.
fn gw_new_addr(w: u64) -> u64 {
    if lv_below(3) != 0 {
        let n = 0;
        let i = 0;
        while i < lv_na && i < LV_MAX_U fuel LV_MAX_U {
            if gw_get(gw_st_aactive, gw_addr(i)) == 0 {
                if n < LV_MAX_U {
                    gw_pick[n] = i;
                    n = n + 1;
                }
            }
            i = i + 1;
        }
        if n > 0 {
            return lv_wcopy(w, gw_addr(gw_pick_draw(n)));
        }
    }
    return lv_wcopy(w, gw_any());
}

fn gw_epoch() -> u64 {
    let r = lv_below(4);
    if r == 0 {
        return 0;
    }
    if r == 1 {
        return U64_MAX;
    }
    return lv_next() >> (lv_below(64) & 63);
}

fn gen_validator_config_v2_step(step: u64) -> u64 {
    if step == 0 {
        gw_empty_migration();
        gw_genesis(wadd(1, lv_below(6)));
        return 0;
    }
    let count = gw_get(gw_st_count, lv_zww());
    let init = gw_get(gw_st_init, lv_zww());
    let fresh = count >= GW_CAP;
    if init == 0 && lv_below(100) == 0 {
        fresh = 1;
    }
    if lv_below(400) == 0 {
        fresh = 1;
    }
    if fresh {
        let n = 0;
        if lv_below(3) != 0 {
            n = wadd(1, lv_below(6));
        }
        gw_genesis(n);
        if n == 0 {
            if lv_below(2) == 0 {
                gw_empty_migration();
            }
            gw_zero_args();
            lv_wcopy(lv_arg(0), gw_nonzero());
            lv_externs2(gw_op[0], 0);
            lv_op(gw_op[0], 0);
            lv_cells();
            return 0;
        }
        count = gw_get(gw_st_count, lv_zww());
        init = gw_get(gw_st_init, lv_zww());
    }
    if lv_below(4) == 0 {
        gw_block = wadd(gw_block, wadd(1, lv_below(3)));
        gw_block_env();
    }
    lv_externs2(gw_op[0], 0);
    lv_get(LV_X, gw_st_owner, lv_zww(), lv_zww());
    lv_wslot(gw_ownerw(), LV_X);
    let total = 0;
    let i = 0;
    while i < GW_NOPS fuel GW_NOPS {
        if init != 0 {
            total = wadd(total, gw_wt_init[i]);
        } else {
            total = wadd(total, gw_wt_mig[i]);
        }
        i = i + 1;
    }
    let x = lv_below(total);
    let k = 0;
    while k < GW_NOPS fuel GW_NOPS {
        let wt = gw_wt_mig[k];
        if init != 0 {
            wt = gw_wt_init[k];
        }
        if x < wt {
            break;
        }
        x = x - wt;
        k = k + 1;
    }
    if k >= GW_NOPS {
        // unreachable: the draw is below the weights' total
        lv_die(2);
        return 0;
    }
    gw_zero_args();
    let wit = 1;
    if k == 0 {
        // initialize(new_owner)
        lv_wcopy(lv_arg(0), gw_nonzero());
        wit = 0;
    } else if k == 1 {
        // add_validator(sender, validator, public_key, ingress, egress, fee)
        lv_wcopy(lv_arg(0), gw_owner_or_any());
        gw_new_addr(lv_arg(1));
        gw_pk(lv_arg(2));
        gw_endpoints(lv_arg(3), lv_arg(4));
        lv_wcopy(lv_arg(5), gw_any());
        wit = 0;
    } else if k == 2 {
        // transfer_ownership(sender, new_owner)
        lv_wcopy(lv_arg(0), gw_owner_or_any());
        if lv_below(8) == 0 {
            lv_wcopy(lv_arg(1), gw_any());
        } else {
            lv_wcopy(lv_arg(1), gw_nonzero());
        }
        wit = 0;
    } else if k == 3 {
        // set_network_identity_rotation_epoch(sender, epoch)
        lv_wcopy(lv_arg(0), gw_owner_or_any());
        lv_wsmall(lv_arg(1), gw_epoch());
        wit = 0;
    } else if k == 9 {
        // migrate_validator(sender, idx, validator, public_key, ingress)
        lv_wcopy(lv_arg(0), gw_owner_or_any());
        if lv_below(4) != 0 {
            lv_wcopy(lv_arg(0), gw_addr(0));
        }
        let v1 = gw_getn(gw_st_v1, 0);
        let skipped = gw_getn(gw_st_cfg, 3);
        if init == 0 && lv_wsame(gw_ownerw(), lv_zww()) == 0 {
            v1 = gw_getn(gw_st_cfg, 0);
        }
        let idx = 0;
        if v1 > wadd(count, skipped) {
            idx = wsub(wsub(wsub(v1, count), skipped), 1);
        }
        let r = lv_below(8);
        if r == 0 {
            idx = wadd(idx, 1);
        } else if r == 1 {
            idx = load64(lv_polw(lv_below(lv_npol)));
        }
        lv_wsmall(lv_arg(1), idx);
    } else if k == 10 {
        // initialize_if_migrated(sender)
        lv_wcopy(lv_arg(0), gw_owner_or_any());
        if lv_below(4) != 0 {
            lv_wcopy(lv_arg(0), gw_addr(0));
        }
        wit = 0;
    } else {
        let idx = gw_idx(count);
        lv_wcopy(lv_arg(0), gw_idx_sender(idx));
        lv_wsmall(lv_arg(1), idx);
        if k == 5 {
            // rotate_validator(sender, idx, public_key, ingress, egress, validator)
            gw_pk(lv_arg(2));
            gw_endpoints(lv_arg(3), lv_arg(4));
        } else if k == 6 {
            // set_fee_recipient(sender, idx, fee, validator)
            lv_wcopy(lv_arg(2), gw_any());
        } else if k == 7 {
            // set_ip_addresses(sender, idx, ingress, egress, validator)
            gw_endpoints(lv_arg(2), lv_arg(3));
        } else if k == 8 {
            // transfer_validator_ownership(sender, idx, new_address, validator)
            gw_new_addr(lv_arg(2));
        }
    }
    let op = gw_op[k];
    if wit {
        lv_witness(op);
    }
    lv_op(op, 0);
    lv_cells();
    return 0;
}
