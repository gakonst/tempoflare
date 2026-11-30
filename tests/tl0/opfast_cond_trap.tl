// expect: trap
fn main() -> u64 { let a = 1; let b = 0; if a == 1 && b - 1 == 0 { return 1; } return 2; }
@legacy;
