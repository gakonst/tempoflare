// d3xe_full.tl: drivers/node_state_xe.tl's store calls over
// STATE_FILES=full (node/state_full.tl through node/state_api.tl): the
// reference run. A block's writes apply as xe_cold_mem.tl's xc_put does
// (an account group as set_account, ACH zero a destroy, ACC the
// commitment); xe's own calls (undo and re-apply, loads, hand-backs, reads,
// the watermark) do nothing here.

@total fn dz_mode() -> u64 {
    return 0;
}

fn dz_init() -> u64 {
    return 0;
}

@span(d32, 32) fn dz_head(d32: u64) -> u64 {
    return 0;
}

@span(out, 32) fn dz_head_root(out: u64) -> u64 {
    return state_root(out);
}

// Key kid's committed value into o (v3t_rd_a's layout for an account, the
// value at 0 for a slot).
@span(o, 128) fn dz_load(kid: u64, o: u64) -> u64 {
    pf_zero(o, 128);
    let a = dx_ap(dx_kacct(kid));
    if kid < DX_NA {
        let ex = state_exists(a);
        pf_w64(o, 128, 0, ex);
        if ex == 1 {
            state_account(a, mpt_sl(o, 128, 16, 32), mpt_sl(o, 128, 48, 32));
            pf_w64(o, 128, 8, if_nonce);
            state_config_commitment(a, mpt_sl(o, 128, 80, 32));
        }
        return 0;
    }
    return state_sload(a, dx_sp(dx_kslotj(kid)), mpt_sl(o, 128, 0, 32));
}

var dz_bal: [u8; 32];
var dz_hd: [u8; 32];             // the head's digest (ovl_open of the head)

// Block x (number num) on the head (ph 1) or the pending block pd: its n
// writes (w, wb bytes) applied in order, its root into out32, sealed as d32.
@span(pd, 32, pr, 32, w, wb, d32, 32, out32, 32) fn dz_block(x: u64, num: u64, ph: u64, pd: u64, pr: u64, w: u64, wb: u64, n: u64, d32: u64, out32: u64) -> u64 {
    if dz_apply(num, ph, pd, pr, w, wb, n, out32) != 0 {
        return 1;
    }
    if ovl_seal(d32) != IfRes.Ok {
        dx_bad(81, num);
    }
    return 0;
}

// A rejected block: as dz_block, its root into out32, then the open block
// abandoned (never sealed).
@span(pd, 32, pr, 32, w, wb, out32, 32) fn dz_reject(num: u64, ph: u64, pd: u64, pr: u64, w: u64, wb: u64, n: u64, out32: u64) -> u64 {
    dz_apply(num, ph, pd, pr, w, wb, n, out32);
    bk_state_abort();
    return 0;
}

// A block's writes applied on its parent and its root into out32 (open
// after: sealed or abandoned by the caller); 1 when it could not open.
@span(pd, 32, pr, 32, w, wb, out32, 32) fn dz_apply(num: u64, ph: u64, pd: u64, pr: u64, w: u64, wb: u64, n: u64, out32: u64) -> u64 {
    let r = 0;
    if ph == 1 {
        ovl_head(bufaddr(dz_hd));
        r = ovl_open(bufaddr(dz_hd));
    } else {
        r = ovl_open(pd);
    }
    if r != IfRes.Ok || state_begin_block(num, pr) != IfRes.Ok {
        dx_bad(80, num);
        return 1;
    }
    let nonce = 0;
    let gone = 0;
    let k = 0;
    while k < n && k < DX_WMAX fuel DX_WMAX {
        let o = wmul(k, DX_WE);
        if o > wb || wb - o < DX_WE {
            return pf_halt(DX_E);
        }
        let e = mpt_sl(w, wb, o, DX_WE);
        let kid = pf_r32(e, DX_WE, 0);
        let kind = pf_r32(e, DX_WE, 4);
        let v = mpt_sl(e, DX_WE, 8, 32);
        let a = dx_ap(dx_kacct(kid));
        if kind == DX_K_SLOT {
            state_sstore(a, dx_sp(dx_kslotj(kid)), v);
        } else if kind == DX_K_DEL {
            state_destroy(a);
        } else if kind == DX_K_ABAL {
            rlp_copy_from(bufaddr(dz_bal), 32, 0, v, 32, 0, 32);
        } else if kind == DX_K_ANONCE {
            nonce = dx_bdec(v);
        } else if kind == DX_K_ACH {
            if st_is_zero32(v) == 1 {
                state_destroy(a);
                gone = 1;
            } else {
                state_set_account(a, nonce, bufaddr(dz_bal), v);
                gone = 0;
            }
        } else if gone == 0 {
            // an ACC after a group that leaves the account absent (ACH
            // zero) carries its old commitment for undo and applies nothing
            state_set_config_commitment(a, v);
        }
        k = k + 1;
    }
    state_root(out32);
    return 0;
}

fn dz_undo(x: u64) -> u64 {
    return 0;
}

// The forked reader's calls (xe mode only).
fn dz_ready() -> u64 {
    return 0;
}

fn dz_post(k: u64) -> u64 {
    return 0;
}

fn dz_take(wait: u64) -> u64 {
    return 0;
}

fn dz_sync() -> u64 {
    return 0;
}

fn dz_bench(rounds: u64) -> u64 {
    return 0;
}

fn dz_fv_end() -> u64 {
    return 0;
}

fn dz_redo(x: u64) -> u64 {
    return 0;
}

@span(d32, 32) fn dz_commit(d32: u64) -> u64 {
    if ovl_commit(d32) != IfRes.Ok {
        dx_bad(82, 0);
    }
    return 0;
}

@span(d32, 32) fn dz_drop(d32: u64) -> u64 {
    if ovl_drop(d32) != IfRes.Ok {
        dx_bad(83, 0);
    }
    return 0;
}

@span(o, 128) fn dz_fill(kid: u64, o: u64) -> u64 {
    return 0;
}

@span(bal, 32, ch, 32, cc, 32) fn dz_release(kid: u64, ex: u64, nonce: u64, bal: u64, ch: u64, cc: u64) -> u64 {
    return 0;
}

@span(o, 128) fn dz_read(kid: u64, o: u64) -> u64 {
    return 0;
}

// No forked reader in full mode.
fn dz_rdfork() -> u64 {
    return 18446744073709551615;
}

// The store's own root: none here (1).
@span(out, 32) fn dz_store_root(out: u64) -> u64 {
    return 1;
}

fn dz_wm() -> u64 {
    return 0;
}

fn dz_idle() -> u64 {
    return 0;
}

fn dz_xo_n() -> u64 {
    return 0;
}

fn dz_rebuilds() -> u64 {
    return 0;
}

// The genesis lines (A and S, as drivers/node_state_disk.tl's full mode
// reads them) loaded before the dump: the reference has no datadir.
var dz_ga: [u8; 64];
var dz_gb: [u8; 64];
var dz_gc: [u8; 1048576];

fn dz_genesis() -> u64 {
    read_in();
    let pa = bufaddr(dz_ga);
    let pb = bufaddr(dz_gb);
    let pc = bufaddr(dz_gc);
    let it = 0;
    while it < 100000000 fuel 100000000 {
        it = it + 1;
        let tag = get_tag();
        if tag == 0 {
            break;
        }
        if tag == 'A' {
            get_hex(pa, 64);
            get_hex(pb, 64);
            let nonce = get_dec();
            let cl = get_hex(pc, 1048576);
            if cl > 1048576 {
                return pf_halt(DX_E);
            }
            prestate_account(mpt_sl(pa, 64, 0, 20), mpt_sl(pb, 64, 0, 32), nonce, mpt_sl(pc, 1048576, 0, cl), cl);
        } else if tag == 'S' {
            get_hex(pa, 64);
            get_hex(pb, 64);
            get_hex(pc, 1048576);
            prestate_slot(mpt_sl(pa, 64, 0, 20), mpt_sl(pb, 64, 0, 32), mpt_sl(pc, 1048576, 0, 32));
        } else {
            skip_line();
        }
    }
    return 0;
}
@kinds("a test or tool driver: compares its DX_ kinds as numbers");
