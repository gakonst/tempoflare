// @range belongs before a var, not a fn.
// Expected: tl0c: error 60 line 3
@range(5) fn f() -> u64 { return 0; }
fn main() -> u64 { return f(); }
@legacy;
