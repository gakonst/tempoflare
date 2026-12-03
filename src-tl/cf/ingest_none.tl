// cf/ingest_none.tl: the full-state core's ingest when none is linked
// (scripts/cf-full-core.sh CF_INGEST): no fetches; blocks reach the
// follower only through the "#lines" test feed (cf/step_full.tl). Lane
// B's src-tl/cf/ingest.tl defines the same five functions and fetches
// finalized blocks from the upstream (eth_getBlockByNumber with full
// transactions, consensus_getFinalization).

@total fn ig_init(start: u64, boot: u64) -> u64 {
    return 0;
}

// The config's lines (tf_in()[0..n)), after ig_init.
@total fn ig_cfg(n: u64) -> u64 {
    return 0;
}

// A TICK: nothing to do; the next in 60 s.
@total fn ig_tick(now: u64) -> u64 {
    return tf_emit_alarm(wadd(now, 60000000000));
}

@total fn ig_fetched(len: u64, now: u64) -> u64 {
    return 0;
}

// An RPC body the ingest answers: 1 when it wrote the REPLY, else 0.
@total fn ig_rpc(len: u64) -> u64 {
    return 0;
}
