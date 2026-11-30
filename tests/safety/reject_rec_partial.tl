// @rec: one member of a mutual recursion lacks it.
// Expected: tl0c: error 69 line 6
@rec(20) fn a(d: u64) -> u64 { if d == 0 { return 0; } return b(d - 1); }
fn main() -> u64 { return a(20); }
fn c() -> u64 { return 0; }
fn b(d: u64) -> u64 { if d == 0 { return 1; } return a(d - 1); }
@legacy;
