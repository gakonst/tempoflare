// An if that stores a counter joins the branches' intervals, also when
// the join is one value: after "if n != 2 { n = 2; }" n is exactly 2, so
// the insert has room. The rule mutation test (a join kept only when
// lo < hi) rejected this with 73; the regression suite did not notice.
// Runs: exit 3
var q: [u64; 4];
@capacity(4, drop) var n: u64;
fn put(v: u64) -> u64 {
    if n != 2 {
        n = 2;
    }
    q[n] = v;
    n = n + 1;
    return n;
}
fn main() -> u64 { return put(1); }
@legacy;
