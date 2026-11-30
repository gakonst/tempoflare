// @event("reason") marks a cold path: its calls count 0 in their callers'
// bounds and its body is not walked for them (here a report loop with no
// trip bound), so step's budget holds; check0's summary counts the event
// call sites (events 2). Runs: exit 42.
var hits: u64;

@event("trace: only when the counter wraps")
@trusted("scans n words for the report")
fn report(n: u64) -> u64 {
    let i = 0;
    while i < n fuel 1048576 {
        i = i + 1;
    }
    return i;
}

@insns(60)
fn step(x: u64) -> u64 {
    if x == 0 {
        hits = report(argc());
    }
    if x > 1000 {
        return report(x);
    }
    return x + 1;
}

fn main() -> u64 {
    return step(41);
}
