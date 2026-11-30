// @once (tl0c/safety.tl, error 73): the guard var's set must dominate
// the region's exit. Here G is set only on one branch, so the region runs
// on every call until x == 3 and N counts every message.
// Expected: tl0c: error 73 line 8 (no top-level set of G in f's region)
var G: u64;
var N: u64;

@once fn f(x: u64) -> u64 {
    if G == 0 {
        N = N + 1;
        if x == 3 {
            G = 1;
        }
    }
    return N;
}

@run fn e(x: u64) -> u64 {
    return f(x);
}

fn main() -> u64 {
    e(1);
    e(2);
    return e(3);
}
@legacy;
