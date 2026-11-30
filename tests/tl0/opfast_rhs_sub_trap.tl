// expect: trap
fn main() -> u64 { let a = 5; let b = 3; let c = 4; return a | (b - c); }
@legacy;
