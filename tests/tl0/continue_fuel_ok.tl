// expect: exit 5
fn main() -> u64 { let i = 0; while i < 5 fuel 5 { i = i + 1; continue; } return i; }
@legacy;
