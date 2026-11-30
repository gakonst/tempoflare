// expect: trap
fn id(x: u64) -> u64 { return x; }
fn main() -> u64 { let a = 0x100000000; return a * id(0x100000000); }
@legacy;
