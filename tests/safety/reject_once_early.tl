// @once (tl0c/safety.tl, error 73): a return in the region before the
// set of its guard var leaves G at 0, so the region runs again.
// Expected: tl0c: error 73 line 7 (return before G = 1)
var G: u64;
var N: u64;

@once fn f(x: u64) -> u64 {
    if G != 0 {
        return N;
    }
    N = N + 1;
    if x == 0 {
        return N;
    }
    G = 1;
    return N;
}

@run fn e(x: u64) -> u64 {
    return f(x);
}

fn main() -> u64 {
    f(0);
    return e(0);
}
@legacy;
