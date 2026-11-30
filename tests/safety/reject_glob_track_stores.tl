// tlc_hard's repro: after g0 = 1 the checker tracks g0 like a local, and
// the later store g0 = 3 must still reach the store-join that bounds g0 in
// f; with it, p0 * g0 can overflow: error 65.
var g0: u64;

fn f(p0: u64) -> u64 {
    return p0 * g0;
}

@trusted("harness") fn main() -> u64 {
    g0 = 1;
    g0 = 3;
    return f(18446744073709551615) & 1;
}
