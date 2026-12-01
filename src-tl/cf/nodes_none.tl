// The planner's state store hooks (src-tl/cf/plan.tl): none, the stateless
// core. scripts/cf-state-core.sh links src-tl/cf/nodes.tl in its place
// (CF_NODES), with node/witness.tl's backing store.

// Phase 2's proof requests [lo, dq_qn), before they are sent: a store
// drops the keys it already holds.
fn pn_proofs(lo: u64) -> u64 {
    return 0;
}

// The window imported, before dq_save's pg_sync: a store writes its new
// rows.
fn pn_flush() -> u64 {
    return 0;
}
