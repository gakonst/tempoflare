// expect: trap
fn main() -> u64 { let x = 0xffffffffffffffff; let y = 1; x = x + y; return 0; }
@legacy;
