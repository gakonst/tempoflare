// node/rpc.tl's state seam in the Chain DO core (scripts/cf-full-core.sh
// RPC_STATE_FILES with CF_NODE_RPC=1, in node/rpc_state_full.tl's place):
// every account and slot of the head is known (the cf store holds the full
// state), and a block the RPC's ring does not hold loads back from the
// pages (src-tl/cf/rpc.tl tfr_fetch: every block since the node started).
@deterministic;

fn rpc_acct_known(a20: u64) -> u64 {
    return 1;
}

@run(report) @total fn rpc_admit_flush() -> u64 {
    return 0;
}

@total fn rpc_sim_missed() -> u64 {
    return 0;
}

fn rpc_slot_known(a20: u64, k32: u64) -> u64 {
    return 1;
}

fn witness_more(p: u64, n: u64) -> u64 {
    return 0;
}

fn rs_fetch(n: u64) -> u64 {
    return tfr_fetch(n);
}

@span(h32, 32) fn rs_fetch_hash(h32: u64) -> u64 {
    return tfr_fetch_hash(h32);
}

@span(h32, 32) fn rs_fetch_tx(h32: u64) -> u64 {
    return tfr_fetch_tx(h32);
}
