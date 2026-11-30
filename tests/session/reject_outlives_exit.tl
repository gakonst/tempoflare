// tl0c: error 124 line 20. A child-process session marked "outlives;":
// the exit on the error path leaves the child running (#665, #651: a
// child outlived its parent), since an exit does not end what the token
// stands for. Without "outlives;" an exit ends a path like a return.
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
    if bad == 1 {
        exit(4);
    }
    return ch_reap(c);
}
fn main() -> u64 {
    return run(7);
}
@legacy;
