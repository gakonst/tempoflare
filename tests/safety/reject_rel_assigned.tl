// A relation x <= y outlives an assignment to y: after y = 0 the checker
// must not prove y - x (it underflows for x = 3, y = 5). The rule mutation
// test (an sf_assign that keeps a local's version, so relations from
// before an assignment stay valid) accepted this; the regression suite did
// not notice.
// Expected: tl0c: error 65 line 10 (y - x)
fn f(x: u64, y: u64) -> u64 {
    if x <= y {
        y = 0;
        return y - x; // <- error
    }
    return 0;
}

@trusted("an unchecked caller") fn main() -> u64 {
    return f(3, 5);
}
