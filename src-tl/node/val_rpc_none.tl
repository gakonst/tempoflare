// node/val_rpc.tl's entry points where the node serves no JSON-RPC (voter
// drivers, a validator built without RPC): "H <port>" fails, nothing is
// polled, and node/voter.tl's commit hook does nothing.
@deterministic;

fn vr_listen(port: u64) -> u64 {
    return 1;
}

fn vr_poll() -> u64 {
    return 0;
}

fn vr_anchor(raw: u64, n: u64) -> u64 {
    return 0;
}

// 1 when each committed block's receipts must come from its own
// execution on the committed state (node/voter.tl vt_fin_ovl).
@total fn vt_wants_receipts() -> u64 {
    return 0;
}

@effect(final) fn vt_committed(s: u64) -> u64 {
    return 0;
}
