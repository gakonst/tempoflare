// expect: exit 42
// @event("reason"): a cold path whose calls count 0 in their callers'
// bounds; its body (here a loop with only its fuel) is not walked for them.
@event("trace: only on a wrapped counter")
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
    if x > 1000 {
        return report(x);
    }
    return x + 1;
}

fn main() -> u64 {
    return step(41);
}
