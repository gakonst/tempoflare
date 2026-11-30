// expect: trap
fn id(x: u64) -> u64 { return x; }
fn main() -> u64 { let a = 1; return (a < id(2)) - 2; }
@legacy;
