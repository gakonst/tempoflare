// A room check, then call2: the called code may fill the queue, so the
// insert after it needs a new room check (73). call2 drops every counter
// fact, as a call to a function that stores the counter does. The rule
// mutation test (call2 keeping counter facts) accepted this; the
// regression suite did not notice.
// Expected: tl0c: error 73 line 13
var q: [u64; 4];
@capacity(4, drop) var n: u64;
fn put(f: u64, v: u64) -> u64 {
    if n != 4 {
        call2(f, v, v);
        q[n] = v;
        n = n + 1;
    }
    return n;
}
fn main() -> u64 { return put(0, 1); }
@legacy;
