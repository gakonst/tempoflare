// node/rpc.tl's tracing entry where tracing is not linked (the validator
// builds, whose state backend keeps its own names): debug_trace* and
// trace_* fall through to "method not found", and node/rpc_call.tl's
// traced runs (rc_tr) never start.
@deterministic;

@roots(report) fn rpc_trace_dispatch(m: u64, mn: u64) -> u64 {
    return 0;
}

fn rc_tr_begin() -> u64 {
    return 0;
}

fn rc_tr_done(t: u64) -> u64 {
    return 0;
}
