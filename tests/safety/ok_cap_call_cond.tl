// The fix for reject_cap_call_cond.tl: the call first, then the room check
// on the counter it may have stored.
// Runs: exit 2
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
    if take(v) == v && n != 4 {
        q[n] = v;
        n = n + 1;
    }
    return n;
}
fn main() -> u64 { return put(1); }
@legacy;
