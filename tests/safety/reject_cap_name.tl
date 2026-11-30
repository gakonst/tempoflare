// @effect takes one identifier: a number is 60.
// Expected: tl0c: error 60 line 3
@effect(7) fn f(x: u64) -> u64 { return x; }
fn main() -> u64 { return f(0); }
@legacy;
