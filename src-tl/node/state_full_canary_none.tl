// state_full_canary_none.tl: the test-only seam of node/state_full.tl's
// overlay canaries, linked just ahead of it (node/sources.sh). Each call
// answers 0: node builds link no canary state or code. The test drivers
// (drivers/node_state_full.tl, node_state_disk.tl, the refck_state_full and
// refck_pipe lists) link src-tl/tests/sf_canary.tl in its place, whose
// sf_canary they set. Linked ahead of the callers, so each call inlines to a
// constant and its branch to nothing (docs/ARCHITECTURE.md, "Test-only
// code").

@deterministic;

// 1 (sf_canary 1): a seal loses a record (ovl_seal)
fn tsf_seal() -> u64 {
    return 0;
}

// 1 (sf_canary 2): a drop leaves the dropped writes applied (ovl_drop)
fn tsf_drop() -> u64 {
    return 0;
}

// 1 (sf_canary 3): a read of the lazy head never puts it back (bk_state_home_a/_s)
fn tsf_lazy() -> u64 {
    return 0;
}

// 1 (sf_canary 4): a lazy read tests only the top applied overlay's records (sf_lz_clean)
fn tsf_top() -> u64 {
    return 0;
}
