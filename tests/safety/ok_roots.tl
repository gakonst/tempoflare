// The fix of reject_roots_unbound.tl: every root of the method switch
// carries a bound in the method's real limit (LOG_COST steps per log, at
// most MAX_LOGS logs), and a nested switch (rpc_more, itself @roots) makes
// its own callees roots. A root's @bound is checked like any other (62).
// Runs: exit 2 (two logs with topic 5).
const MAX_LOGS = 10000;         // logs one eth_getLogs answer may hold
const LOG_COST = 8;             // steps per log answered
var log_topic: [u64; MAX_LOGS];
var n_logs: u64;

@bound(16) fn m_block_number() -> u64 {
    return 7;
}

@bound(16) fn m_chain_id() -> u64 {
    return 4217;
}

@bound(LOG_COST * MAX_LOGS) fn m_get_logs(t: u64) -> u64 {
    let i = 0;
    let c = 0;
    while i < n_logs && i < MAX_LOGS fuel MAX_LOGS {
        if log_topic[i] == t {
            c = c + 1;
        }
        i = i + 1;
    }
    return c;
}

@roots fn rpc_more(m: u64) -> u64 {
    if m == 3 {
        return m_chain_id();
    }
    return 0;
}

@roots fn rpc_dispatch(m: u64, a: u64) -> u64 {
    if m == 1 {
        return m_block_number();
    }
    if m == 2 {
        return m_get_logs(a);
    }
    return rpc_more(m);
}

fn main() -> u64 {
    log_topic[0] = 5;
    log_topic[1] = 6;
    log_topic[2] = 5;
    n_logs = 3;
    return rpc_dispatch(2, 5);
}

@legacy;
