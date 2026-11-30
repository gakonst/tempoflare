// A child-process session marked "outlives;": every exit path ends the
// token first (the kill and reap), so the exit leaves nothing running. An
// exit while the token is 0 (the fork failed, or the child's own branch)
// holds nothing. Runs: exit 0.
session Child {
    -> Running by ch_spawn;
    Running -> by ch_reap;
    outlives;
}
var bad: u64;
fn ch_spawn(n: u64) -> Running {
    return n;
}
fn ch_reap(c: Running) -> u64 {
    return 0;
}
fn run(n: u64) -> u64 {
    let c = ch_spawn(n);
    if c == 0 {
        exit(3);
    }
    if bad == 1 {
        ch_reap(c);
        exit(4);
    }
    return ch_reap(c);
}
fn main() -> u64 {
    return run(7);
}
@legacy;
