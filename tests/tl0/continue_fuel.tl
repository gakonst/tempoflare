// expect: trap
fn main() -> u64 { let i = 0; while i < 5 fuel 4 { i = i + 1; continue; } return i; }
@legacy;
