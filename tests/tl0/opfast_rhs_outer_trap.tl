// expect: trap
fn main() -> u64 { let a = 5; let b = 0xff; return a - (b & 7); }
@legacy;
