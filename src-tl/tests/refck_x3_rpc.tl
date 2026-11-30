// refck_x3's stand-in for node/val_rpc_none.tl (tests/xe/refck_x3.sh links
// it in that file's place in the offline builder's list): the same entry
// points, except that vt_wants_receipts answers imp_keep (1 once the
// checker turns the RPC's kept receipts on), so the checker runs the node
// as a validator whose RPC keeps each block's receipts and senders
// (node/voter.tl vt_rx_save, read back with vt_rx_load: the from and
// feePayer node/rpc.tl serves). It declares no global, so no global of the
// builder's moves. The validator and follower builds never link it.
fn vr_listen(port: u64) -> u64 {
    return 1;
}

fn vr_poll() -> u64 {
    return 0;
}

fn vr_anchor(raw: u64, n: u64) -> u64 {
    return 0;
}

@total fn vt_wants_receipts() -> u64 {
    return imp_keep;
}

@effect(final) fn vt_committed(s: u64) -> u64 {
    return 0;
}
