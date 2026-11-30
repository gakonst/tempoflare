// expect: trap
fn main() -> u64 { let a = 0xffffffffffffffff; return 0 - ((a << 4) | (a >> 60)); }
@legacy;
