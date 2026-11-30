// address_registry's generator for the live driver (oracle/live.tl's
// interface). examples/precompiles/address_registry.tl against
// AddressRegistry (oracle/src/precompiles/address_registry.rs). After NEW
// and UNIVERSE: CELLS (genesis), TIME (T0 + seed % 4096); then per step
//   - one step in 40: ENV genesis (the mined pair registers once per
//     genesis), CELLS;
//   - one in 40: ENV squat (the mined pair's master id registered to an
//     address of the universe without checks), CELLS;
//   - half the steps a view (get_master of an id of the universe, else
//     resolve_recipient, resolve_virtual_address, is_virtual_address,
//     decode_virtual_address or is_implicitly_approved of any address):
//     EXTERNS2, OP, CELLS;
//   - else register_virtual_master: the sender is actor 0 (the mined master) half
//     the time, with the mined salt mostly, else any address and word;
//     EXTERNS2, WITNESS (master_id, bytes [4:8] of the registration hash),
//     OP, CELLS.
// UNIVERSE (address_registry.rs): actor 0 is test_util's VIRTUAL_MASTER,
// then three actors, address(0), a virtual address and pathUSD; bytes32
// words the mined salt, 0 and two others; u64 ids the mined master id, 0, 1.

const GAR_MSG_LEN = 148;

var gar_msgs: [u8; GAR_MSG_LEN] = "register_virtual_mastergenesissquatget_masterresolve_recipientresolve_virtual_addressis_virtual_addressdecode_virtual_addressis_implicitly_approved";
var gar_reg: u64;
// the views: get_master, then the five of one address
var gar_view: [u64; 6];
// Their names in gar_msgs after "squat": view i's offset and length.
@total fn gar_vo(i: u64) -> u64 {
    if i == 0 {
        return 35;
    }
    if i == 1 {
        return 45;
    }
    if i == 2 {
        return 62;
    }
    if i == 3 {
        return 85;
    }
    if i == 4 {
        return 103;
    }
    return 125;
}

@total fn gar_vn(i: u64) -> u64 {
    if i == 0 {
        return 10;
    }
    if i == 1 {
        return 17;
    }
    if i == 2 {
        return 23;
    }
    if i == 3 {
        return 18;
    }
    return 22;
}

@span(w, 32) fn gar_name(w: u64, o: u64, n: u64) -> u64 {
    if n > 32 || o > GAR_MSG_LEN {
        lv_die(2);
    }
    lv_wzero(w);
    let i = 0;
    while i < n fuel 32 {
        let k = o + i;
        if k >= GAR_MSG_LEN {
            lv_die(2);
        }
        lv_st8(w, i, gar_msgs[k]);
        i = i + 1;
    }
    return 0;
}

fn gen_address_registry_init() -> u64 {
    gar_name(lv_rqw(0), 0, 23);
    gar_reg = lv_need_op_w(lv_rqw(0));
    let i = 0;
    while i < 6 fuel 6 {
        gar_name(lv_rqw(0), gar_vo(i), gar_vn(i));
        gar_view[i] = lv_need_op_w(lv_rqw(0));
        i = i + 1;
    }
    return 0;
}

fn gen_address_registry_start(seed: u64) -> u64 {
    lv_ask(T_CELLS, lv_list());
    lv_ts = LV_T0 + seed % 4096;
    lv_time();
    return 0;
}

fn gen_address_registry_step(step: u64) -> u64 {
    if lv_below(40) == 0 {
        gar_name(lv_rqw(0), 23, 7);
        lv_wzero(lv_rqw(1));
        lv_wzero(lv_rqw(2));
        lv_wzero(lv_rqw(3));
        lv_env4();
        lv_cells();
    }
    if lv_below(40) == 0 {
        gar_name(lv_rqw(0), 30, 5);
        lv_wcopy(lv_rqw(1), lv_addrw(lv_below(lv_naddr)));
        lv_wzero(lv_rqw(2));
        lv_wzero(lv_rqw(3));
        lv_env4();
        lv_cells();
    }
    if lv_below(2) == 0 {
        let v = lv_below(6) % 6;
        if v == 0 {
            // the ids (UNIVERSE's fifth list): the mined one, 0 and 1
            lv_wcopy(lv_arg(0), lv_polw(lv_below(lv_npol)));
        } else {
            lv_wcopy(lv_arg(0), lv_addrw(lv_below(lv_naddr)));
        }
        lv_externs2(gar_view[v], 0);
        lv_op(gar_view[v], 0);
        lv_cells();
        return 0;
    }
    lv_wzero(lv_arg(2));
    if lv_below(2) == 0 {
        lv_wcopy(lv_arg(0), lv_addrw(0));
        let s = 0;
        if lv_below(4) == 0 {
            s = lv_below(lv_nb32);
        }
        lv_wcopy(lv_arg(1), lv_b32w(s));
    } else {
        lv_wcopy(lv_arg(0), lv_addrw(lv_below(lv_naddr)));
        lv_wcopy(lv_arg(1), lv_b32w(lv_below(lv_nb32)));
    }
    lv_externs2(gar_reg, 1);
    lv_witness(gar_reg);
    lv_op(gar_reg, 0);
    lv_cells();
    return 0;
}
