// expect: exit 5
// A counted loop (i < 10, fuel 10, i = i + 1 first, i assigned nowhere
// else) runs with no fuel counter; continue after the step still counts.
fn main() -> u64 { let n = 0; let i = 0; while i < 10 && n < 99 fuel 10 { i = i + 1; if i % 2 == 0 { continue; } n = n + 1; } return n; }
@legacy;
