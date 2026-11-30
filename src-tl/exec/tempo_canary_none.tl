// tempo_canary_none.tl: the test-only seam of exec/tempo.tl's write-back
// canary, linked just ahead of it (exec/build.d/60-tempo.list). The call is a
// no-op: no build reads the knob or links the canary's code. The node test
// builds (CANARIES=1, node/sources.sh) link src-tl/tests/tempo_canary.tl in
// its place, which reads TL_WBCANARY (tests/node/par, builder_writeback).
// Linked ahead of the caller, so the call inlines to nothing
// (docs/ARCHITECTURE.md, "Test-only code").

@deterministic;

// a batched write-back's flush, its entries sorted (tp_bat_flush)
fn tct_wb_flush() -> u64 {
    return 0;
}
