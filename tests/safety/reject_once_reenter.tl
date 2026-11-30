// @once (tl0c/safety.tl, error 73): no call before the region's set of
// its guard var may reach the function: here g calls f again while G is
// still 0, so the region runs four times.
// Expected: tl0c: error 73 line 20 (g() before G = 1 reaches f)
var G: u64;
var N: u64;
var C: u64;

fn g() -> u64 {
    if C < 3 {
        C = C + 1;
        return f(0);
    }
    return 0;
}

@once fn f(x: u64) -> u64 {
    if G == 0 {
        N = N + 1;
        g(); // <- error
        G = 1;
    }
    return N;
}

@run fn e(x: u64) -> u64 {
    return f(x);
}

fn main() -> u64 {
    return e(3);
}
@legacy;
