// expect: trap
fn main() -> u64 { let a = 5; let b = 0xffffffffffffffff; return a - (b + 1); }
@legacy;
