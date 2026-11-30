// expect: exit 8
// An inlined leaf at the deepest depth allowed (10000: main 1, f(9997) 2,
// f(0) 9999, leaf 10000) runs.
fn leaf(x: u64) -> u64 { return x + 1; }
fn f(n: u64) -> u64 { if n == 0 { return leaf(7); } return f(n - 1); }
fn main() -> u64 { return f(9997); }
@legacy;
