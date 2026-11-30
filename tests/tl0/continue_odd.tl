// expect: exit 25
fn main() -> u64 { let i = 0; let s = 0; while i < 10 fuel 10 { i = i + 1; if i % 2 == 0 { continue; } s = s + i; } return s; }
@legacy;
