// Snapshot stubs for follower builds without the full state (node/snap.tl
// needs STATE_FILES=full): a P, U or I line is refused (exit 8, past the parallel
// workers' drain: PxWorker).

@deterministic;

fn snap_get_path(load: u64) -> ! {
    return px_exit(8);
}

fn snap_write(epoch_len: Len) -> ! {
    return px_exit(8);
}

// (node/val_glue.tl's node_stop: its snap_write then refuses the snapshot)
@span(path, pn) fn snap_set_path(path: u64, pn: u64) -> u64 {
    return 0;
}

fn snap_load() -> ! {
    return px_exit(8);
}

var sn_epoch_len: Len;
var sn_par: u64;
var sn_split: u64;
var sn_keep: u64;
var sn_yoff: u64;

fn snap_load_delta() -> ! {
    return px_exit(8);
}

fn snap_track_begin() -> ! {
    return px_exit(8);
}

var sn_lpath: u64;

// node/snap.tl's snapshot path: none here (snap_get_path refused the
// line first), an empty one.
var sn_lpb: [u8; 8];
@span(return, 8) fn sn_lp() -> u64 {
    return bufaddr(sn_lpb);
}

fn snap_image_write(epoch_len: Len) -> ! {
    return px_exit(8);
}
