// node/rpc_proof.tl's seam (pf_*) in the Chain DO core (scripts/cf-full-core.sh
// RPC_STATE_FILES with CF_NODE_RPC=1): node/rpc.tl's rh_goto positions the
// state at an older block through the state history (src-tl/cf/hist.tl:
// every account and slot read answers its value after that block, from the
// node's own recorded changes), for any block from the history's first on
// (pf_window: no window). No proof nodes: eth_getProof answers unavailable,
// as node/rpc_proof_disk3.tl does.

@deterministic;

@total fn pf_ready() -> u64 { return 0; }

// The state at block b: 0, or 1 when the history does not reach it. The
// root is not recomputed (the store keeps the head's trie only); every
// value the history answers was recorded by a block whose root matched.
@span(root32, 32) fn pf_goto(b: u64, root32: StateRoot) -> u64 {
    return hs_goto(b);
}

fn pf_home() -> u64 {
    return hs_home();
}

fn pf_oldest() -> u64 {
    return hs_lo_load();
}

@total fn pf_window() -> u64 {
    return 4611686018427387904;
}

@total fn pf_account(addr20: u64) -> u64 { return 0; }
@total fn pf_acct_nodes(addr20: u64) -> u64 { return 1; }
@total fn pf_slot(addr20: u64, key32: u64, out32: u64) -> u64 { return 1; }
@total fn pf_slot_nodes(addr20: u64, key32: u64) -> u64 { return 1; }
