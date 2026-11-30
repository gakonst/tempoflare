// expect: trap
var g: u64;
fn id(x: u64) -> u64 { return x; }
fn main() -> u64 { g = 0x100000000; return id(0x100000000) * g; }
@legacy;
