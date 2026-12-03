// What drivers/node_follow.tl reads of the RPC's trace capture
// (node/rpc_trace_state.tl) in a core that links the JSON-RPC without
// tracing (scripts/cf-tlc.sh CF_NODE_RPC=1: node/rpc_trace_none.tl): no capture,
// no code table, no blocks held for traces.
@deterministic;

machine TrsReady {
    Unset, Ready;
    Unset -> Ready;
    Ready -> Ready;
}
var trs_ready: TrsReady;
var tc_code_cap: u64;
var tc_used: u64;
var tc_chp: u64;

@total fn tc_oldest() -> u64 {
    return RS_NONE;
}

@total fn tc_blocks() -> u64 {
    return 0;
}
