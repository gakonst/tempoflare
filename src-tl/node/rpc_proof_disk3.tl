// node/rpc_proof.tl's seam (pf_*) for STATE_FILES=disk3 (node/state_disk3.tl):
// no proof nodes yet (the store keeps no trie nodes below its bucket depth,
// docs/engine/disk3.md lists eth_getProof as a follow-up), so every proof
// answers unavailable.

@deterministic;

@total fn pf_ready() -> u64 { return 1; }
@total fn pf_goto(b: u64, root32: StateRoot) -> u64 { return 1; }
@total fn pf_home() -> u64 { return 0; }
@total fn pf_oldest() -> u64 { return 18446744073709551615; }
@total fn pf_account(addr20: u64) -> u64 { return 0; }
@total fn pf_acct_nodes(addr20: u64) -> u64 { return 1; }
@total fn pf_slot(addr20: u64, key32: u64, out32: u64) -> u64 { return 1; }
@total fn pf_slot_nodes(addr20: u64, key32: u64) -> u64 { return 1; }
