// Past bug class: an entry point nobody bounded. An RPC method or a block
// pipeline stage is where a peer's or a user's input meets the node's
// time, and a handler added without a bound is how O(n^2) work reached
// production (tempolang#183, #202, #214). @roots on the dispatcher makes
// every function it calls a root, and a root without @bound (or @roots, a
// nested dispatcher) stops the build.
// Expected: tl0c: error 78 line 20 (m_get_logs is a root without @bound)
const MAX_LOGS = 10000;         // logs one eth_getLogs answer may hold
const LOG_COST = 8;             // steps per log answered
var log_topic: [u64; MAX_LOGS];
var n_logs: u64;

@bound(16) fn m_block_number() -> u64 {
    return 7;
}

// eth_getLogs: the logs whose topic is t (count). Its loop is bounded, but
// nothing says what the method may cost, so a later change could make it
// anything.
fn m_get_logs(t: u64) -> u64 { // <- error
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

// The method switch: each method's function is a root.
@roots fn rpc_dispatch(m: u64, a: u64) -> u64 {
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
