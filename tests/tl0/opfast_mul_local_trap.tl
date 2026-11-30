// expect: trap
fn main() -> u64 { let a = 0x100000000; let b = 0x100000000; return a * b; }
@legacy;
