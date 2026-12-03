// The planner of a core fed only through its RPC event (scripts/cf-rpc-core.sh,
// CF_PLAN in scripts/cf-tlc.sh): no fetches and no alarms of its own; the
// follower's vector lines come as "#lines" test feeds (step.tl fs_lines)
// and every other request goes to the JSON-RPC (src-tl/cf/rpc.tl tfr_rpc).
// The cf store commits without syncing (cs_nosync) and each feed ends
// with the RPC's records written and one pg_sync, as a fetching planner's
// step does.

var dq_idle_ns: u64;

fn dq_init(start: u64, boot: u64) -> u64 {
    cs_nosync = 1;
    return 0;
}

@total fn dq_tick(now: u64) -> u64 {
    return 0;
}

@total fn dq_fetched(len: u64, now: u64) -> u64 {
    return 0;
}

fn dq_rpc(len: u64) -> u64 {
    return tfr_rpc(len);
}

// The end of a "#lines" feed (step.tl fs_lines): its writes committed.
fn dq_lines_end() -> u64 {
    tfr_flush();
    pg_sync();
    return 0;
}
