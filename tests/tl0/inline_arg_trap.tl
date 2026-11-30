// expect: trap
// An overflow in an argument of an inlined call traps before its body runs.
fn pick(a: u64, b: u64) -> u64 { return a * b; }
fn main() -> u64 { let m = 18446744073709551615; return pick(1, m + 1); }
@legacy;
