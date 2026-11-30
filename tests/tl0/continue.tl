// expect: exit 3
fn main() -> u64 { let n = 0; let i = 0; while i < 3 fuel 3 { i = i + 1; let j = 0; while j < 4 fuel 4 { j = j + 1; if j > 1 { continue; } n = n + 1; } } return n; }
@legacy;
