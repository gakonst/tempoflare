// x % b is x only when x < b: for x = 8 and b = 8 it is 0, so r - 1 wraps.
// A rule mutation kept x's interval when hi(x) == lo(b).
// Expected: tl0c: error 65 line 7 (r - 1)
fn f() -> u64 {
    let x = 8;
    let r = x % 8;
    return r - 1; // <- error
}

fn main() -> u64 {
    return f() & 0;
}
