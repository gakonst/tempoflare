// A room check and a call in one condition: the condition runs left to
// right, so take() can fill the queue after n != 4 was read, and the insert
// then writes q[4] and leaves n at 5. The checker once kept n != 4 across
// the call (found by fuzz_tlc sound ... cap).
// Expected: tl0c: error 73 line 18
var q: [u64; 4];
@capacity(4, drop) var n: u64;
fn take(v: u64) -> u64 {
    if n < 4 {
        q[n] = v;
        n = n + 1;
    }
    return v;
}
fn put(v: u64) -> u64 {
    if n != 4 && take(v) == v {
        q[n] = v;
        n = n + 1;
    }
    return n;
}
fn main() -> u64 { return put(1); }
@legacy;
