// expect: trap
// An overflow inside an inlined body traps (tl0c inlines sub).
fn sub(a: u64, b: u64) -> u64 { return a - b; }
fn main() -> u64 { let x = 1; return sub(x, 2); }
@legacy;
