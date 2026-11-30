// @ensures and @modifies (tl0c/ensures.tl): each clause proven at every
// return, callers rely on it. clamp's "result <= n" bounds buf's index in
// use_clamp (without it, 65: main's clamp(1000, ..) widens its inferred
// result to 1000); step's
// "owed == 0" and push's "result <= 1" bound buf's other indexes after the
// calls; push's "n_used >= old(n_used)" holds through
// "n_used = n_used + 1".
// Runs: exit 0
var owed: u64;
var mode: u64;
var buf: [u64; 16];
var n_used: u64;

@ensures(owed == 0 && result <= 1 && mode == old(mode))
@modifies(owed)
fn step() -> u64 {
    let k = owed;
    owed = 0;
    if k == 0 {
        return 0;
    }
    return 1;
}

@ensures(result <= n)
fn clamp(n: u64, x: u64) -> u64 {
    if x > n {
        return n;
    }
    return x;
}

@ensures(n_used >= old(n_used) && result <= 1)
@modifies(n_used, buf)
fn push(v: u64) -> u64 {
    if n_used >= 16 {
        return 0;
    }
    buf[n_used] = v;
    n_used = n_used + 1;
    return 1;
}

fn use_clamp(i: u64) -> u64 {
    let k = clamp(15, i);
    buf[k] = 1;
    owed = 3;
    let r = step();
    buf[owed + 15] = r;
    return buf[push(7) + 14];
}

fn main() -> u64 {
    mode = clamp(1000, 2);
    use_clamp(40);
    return owed;
}
