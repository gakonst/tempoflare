// cf/snap_cf.tl: the follower's snapshot lines over the cf store
// (STATE_FILES=cf; scripts/node-follow/build.sh links it in place of
// node/snap_stub.tl). "U <path> ..." loads a TLSNAP02 into the empty store
// through cf/snap_import.tl, then takes the snapshot's block as the parent
// of the next one and the fin state as node/snap.tl's sn_apply_header
// does, and prints its "snapshot_load" line. Writing snapshots (P, I) and
// deltas are refused (exit 8), as node/snap_stub.tl refuses them.

@deterministic;
@trusted("the follower's input line and the snapshot's header, through the same globals node/snap.tl uses; the file read in CFS_BUF chunks into cfs_buf");

const CFS_BUF = 4194304;
var cfs_buf: [u8; CFS_BUF];
var sn_epoch_len: Len;
var sn_par: u64;
var sn_split: u64;
var sn_keep: u64;
var sn_yoff: u64;
var sn_lpath: u64;
var sn_lpb: [u8; 4096];
var cfs_once: u64;
var cfs_w: [u8; 112] = "snapshot_load accounts slots codes bytes us chunks snapshot_root ok bad read_fail root ";

@trusted("cf snapshot glue: the follower line and header globals") @span(return, 4096) fn sn_lp() -> u64 {
    return bufaddr(sn_lpb);
}

@trusted("cf snapshot glue: the follower line and header globals") fn cfs_word(k: u64) -> u64 {
    let i = 0;
    while k > 0 && i < 112 fuel 112 {
        if cfs_w[i] == ' ' {
            k = k - 1;
        }
        i = i + 1;
    }
    while i < 112 && cfs_w[i] != ' ' fuel 112 {
        put(cfs_w[i]);
        i = i + 1;
    }
    return 0;
}

@trusted("cf snapshot glue: the follower line and header globals") fn cfs_kv(k: u64, v: u64) -> u64 {
    put(' ');
    cfs_word(k);
    put('=');
    put_num(v);
    return 0;
}

// The path token of the current line (load 1: the snapshot to load).
@trusted("cf snapshot glue: the follower line and header globals") fn snap_get_path(load: u64) -> u64 {
    if load != 1 {
        return px_exit(8);
    }
    skip_sp();
    let e = in_len;
    if e > IN_CAP {
        exit(5);
    }
    let p = ip;
    let n = 0;
    while p < e && inb[p] != ' ' && inb[p] != '\n' && inb[p] != '\r' && n < 4000 fuel IN_CAP {
        sn_lpb[n] = inb[p];
        p = p + 1;
        n = n + 1;
    }
    ip = p;
    sn_lpb[n] = 0;
    return n;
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

// The snapshot into the store: 0 when its root is the header's, else 1.
@trusted("cf snapshot glue: the follower line and header globals") fn snap_load() -> u64 {
    if cfs_once == 1 {
        return 1;
    }
    cfs_once = 1;
    let t0 = fol_now_us();
    cf_init();
    cf_gen_close();
    let fd = cf_file_open(sn_lp());
    if slt(fd, 0) == 1 {
        cfs_word(10);
        put(10);
        flush();
        return 1;
    }
    let don = cs_diff_on;
    cs_diff_on = 0;                 // the import's chunks are no blocks for the replicas
    cfi_begin();
    let off = 0;
    let it = 0;
    while it < 1073741824 fuel 1073741824 {
        let r = cf_file_read(fd, bufaddr(cfs_buf), CFS_BUF, off);
        if slt(r, 1) == 1 {
            break;
        }
        if cfi_feed(bufaddr(cfs_buf), r) != 0 {
            break;
        }
        off = off + r;
        it = it + 1;
    }
    cf_file_close(fd);
    let bad = cfi_end();
    cs_diff_on = don;
    let h = bufaddr(cfi_hdr);
    let ok = 0;
    if bad == 0 && load64(h + 8) == imp_chain {
        ok = 1;
    }
    // the snapshot's block as the parent of the next one (node/snap.tl sn_apply_header)
    imp_have_parent = ok;
    imp_p_number = load64(h + 16);
    imp_p_ms = load64(h + 24);
    imp_p_gas_limit = load64(h + 32);
    imp_p_gas_used = load64(h + 40);
    imp_p_base_fee = load64(h + 48);
    imp_p_excess = load64(h + 56);
    imp_p_blob_used = load64(h + 64);
    sn_epoch_len = load64(h + 72);
    st_cp32(imp_p_hash_m(), h + 264);
    st_cp32(imp_p_sroot_m(), h + 296);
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
    cfs_word(0);
    put(' ');
    put_num(load64(h + 16));
    cfs_kv(1, cfi_na);
    cfs_kv(2, cfi_ns);
    cfs_kv(3, cfi_nc);
    cfs_kv(4, cfi_bytes);
    cfs_kv(5, wsub(fol_now_us(), t0));
    cfs_kv(6, cfi_chunks);
    put(' ');
    cfs_word(7);
    put('=');
    if ok == 1 {
        cfs_word(8);
    } else {
        cfs_word(9);
        put(' ');
        put_num(cfi_err);
    }
    put(10);
    flush();
    return 1 - ok;
}
