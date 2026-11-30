// expect: trap
// i < 3 || ... is not a counted condition, so the loop keeps its fuel.
fn main() -> u64 { let i = 0; let k = 0; while i < 3 || k < 5 fuel 4 { i = i + 1; k = k + 1; } return i; }
@legacy;
