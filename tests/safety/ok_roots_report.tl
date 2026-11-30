// @roots(report): a dispatcher whose roots are not all bounded yet (the
// node's, today). build0 accepts it; tlc check0 lists each root without a
// bound as 78 and counts them on its roots line, and a root that has a
// bound is checked as always (62).
// Runs: exit 2 (two logs with topic 5).
// Expected: build0 ok; check0 exit 1 with violation 78 line 17
const MAX_LOGS = 10000;
var log_topic: [u64; MAX_LOGS];
var n_logs: u64;

@bound(16) fn m_block_number() -> u64 {
    return 7;
}

// Not bounded yet: listed (78) and counted as finite (its cost is known,
// so a bound could be written today).
fn m_get_logs(t: u64) -> u64 {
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

@roots(report) fn rpc_dispatch(m: u64, a: u64) -> u64 {
    if m == 1 {
        return m_block_number();
    }
    if m == 2 {
        return m_get_logs(a);
    }
    return 0;
}

fn main() -> u64 {
    log_topic[0] = 5;
    log_topic[1] = 6;
    log_topic[2] = 5;
    n_logs = 3;
    return rpc_dispatch(2, 5);
}

@legacy;
