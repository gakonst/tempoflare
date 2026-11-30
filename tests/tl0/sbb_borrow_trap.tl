// expect: trap
fn main() -> u64 { return sbb(1, 2, 18446744073709551615); }
@legacy;
