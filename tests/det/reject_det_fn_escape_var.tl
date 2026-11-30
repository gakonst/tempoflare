// A function's escape goes before a function only: before a var it is 60.
// Expected: tl0c: error 60 line 5
@deterministic;
@nondeterministic("a table")
var t: [u64; 4];
fn main() -> u64 { return t[0] & 0; }
@legacy;
