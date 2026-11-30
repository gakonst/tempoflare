// A bare counter as a condition, then a call in the same condition: take()
// empties the queue after n was read as nonzero, so n - 1 underflows. The
// condition's fact on n must not outlive the call. The rule mutation test
// (a bare identifier constrained whether or not it is a fresh local)
// accepted this; the regression suite did not notice.
// Expected: tl0c: error 65 line 15 (n - 1)
var q: [u64; 4];
@capacity(4, drop) var n: u64;
fn take() -> u64 {
    n = 0;
    return 1;
}
fn pop() -> u64 {
    if n && take() == 1 {
        n = n - 1;
    }
    return n;
}
fn main() -> u64 { return pop(); }
