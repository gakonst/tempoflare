// node/pr_bp_none.tl: the build's block parts hooks (node/pr_bp.tl) in
// every build without the validator's glue (node/sources.sh BP_HOOK: the
// offline builder, the voter and RPC drivers, the follower, the importer
// and the tests): no stream ever opens, so node/import.tl's loop never
// calls pb_tick (imp_bp_on stays 0), and no speculative build streams
// (pb_sp_*, pb_fx_*).

@deterministic;
@total fn pb_open(view: View, ts_ms: Millis) -> u64 { return 0; }
@total fn pb_again(view: View, ts_ms: Millis) -> u64 { return 0; }
@total fn pb_abort() -> u64 { return 0; }
@total fn pb_tick(k: u64) -> u64 { return 0; }
@total fn pb_built(e: u64) -> u64 { return 0; }
@total @span(out, 32) fn pb_close(out: u64) -> u64 { return 0; }
@total fn pb_sp_begin(view: View) -> u64 { return 0; }
@total fn pb_sp_end(kept: u64) -> u64 { return 0; }
@total fn pb_sp_used(view: View) -> u64 { return 0; }
@total fn pb_fx_fork(view: View) -> u64 { return 0; }
@total fn pb_fx_kid() -> u64 { return 0; }
@total fn pb_fx_pump() -> u64 { return 0; }
@total fn pb_fx_gone() -> u64 { return 0; }
@total fn pb_sp_skip(view: View) -> u64 { return 0; }
