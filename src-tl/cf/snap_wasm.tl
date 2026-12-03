// cf/snap_wasm.tl: the follower's snapshot lines in the full-state core
// (scripts/cf-full-core.sh; cf/snap_cf.tl's counterpart without files).
// A U line is refused: the snapshot arrives as admin events, chunk by
// chunk (cf/full.tl cfx_step over cf/snap_import.tl), and cfs_header
// takes its header into the follower once its root checked: the
// snapshot's block as the parent of the next one and the finalization
// state, as node/snap.tl's sn_apply_header does. Writing snapshots (P, I)
// and deltas are refused (exit 8), as node/snap_stub.tl refuses them.

@deterministic;
@trusted("the follower's input line and the snapshot's header, through the same globals node/snap.tl uses");

var sn_epoch_len: Len;
var sn_par: u64;
var sn_split: u64;
var sn_keep: u64;
var sn_yoff: u64;
var sn_lpath: u64;
var sn_lpb: [u8; 4096];

@trusted("cf snapshot glue: the follower line and header globals") @span(return, 4096) fn sn_lp() -> u64 {
    return bufaddr(sn_lpb);
}

@trusted("cf snapshot glue: the follower line and header globals") fn snap_get_path(load: u64) -> ! {
    return px_exit(8);
}

@trusted("cf snapshot glue: the follower line and header globals") fn snap_write(epoch_len: Len) -> ! {
    return px_exit(8);
}

@trusted("cf snapshot glue: the follower line and header globals") @span(path, pn) fn snap_set_path(path: u64, pn: u64) -> u64 {
    return 0;
}

@trusted("cf snapshot glue: the follower line and header globals") fn snap_load_delta() -> ! {
    return px_exit(8);
}

@trusted("cf snapshot glue: the follower line and header globals") fn snap_track_begin() -> ! {
    return px_exit(8);
}

@trusted("cf snapshot glue: the follower line and header globals") fn snap_image_write(epoch_len: Len) -> ! {
    return px_exit(8);
}

// A U line: refused (the snapshot comes as admin events).
@trusted("cf snapshot glue: the follower line and header globals") fn snap_load() -> ! {
    return px_exit(8);
}

// The snapshot header at h (CFI_HDR bytes, its root already checked) into
// the follower: its block as the parent of the next one, the fin state.
// 1 when it is this chain's, else 0 (nothing taken).
@trusted("cf snapshot glue: the follower line and header globals") fn cfs_header(h: u64) -> u64 {
    if load64(h + 8) != imp_chain {
        return 0;
    }
    imp_have_parent = 1;
    imp_p_number = load64(h + 16);
    imp_p_ms = load64(h + 24);
    imp_p_gas_limit = load64(h + 32);
    imp_p_gas_used = load64(h + 40);
    imp_p_base_fee = load64(h + 48);
    imp_p_excess = load64(h + 56);
    imp_p_blob_used = load64(h + 64);
    sn_epoch_len = load64(h + 72);
    imp_p_hash_buf();
    st_cp32(imp_p_hash_m(), h + 264);
    st_cp32(imp_p_sroot_m(), h + 296);
    if_bh_put(imp_p_number, h + 264);
    nfin_seen = load64(h + 104);
    nfin_r_epoch = load64(h + 112);
    nfin_r_view = load64(h + 120);
    nfin_next = load64(h + 128);
    let i = 0;
    while i < NFIN_SLOTS fuel NFIN_SLOTS {
        nfin_valid[i] = load64(h + 136 + 8 * i);
        nfin_ep[i] = load64(h + 200 + 8 * i);
        i = i + 1;
    }
    rlp_copy(nfin_idsp(), h + 328, 96 * NFIN_SLOTS);
    return 1;
}
