// expect: trap
// The body assigns i again, so the loop is not counted and keeps its fuel.
fn main() -> u64 { let i = 0; while i < 3 fuel 3 { i = i + 1; if i == 3 { i = 0; } } return i; }
@legacy;
