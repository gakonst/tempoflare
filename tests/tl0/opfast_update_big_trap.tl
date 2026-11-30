// expect: trap
fn main() -> u64 { let x = 0x8000000000000000; x = x + 0x8000000000000000; return 0; }
@legacy;
