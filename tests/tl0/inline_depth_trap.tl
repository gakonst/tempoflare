// expect: trap
// One deeper, the inlined leaf's depth guard (10001) traps as its call did.
fn leaf(x: u64) -> u64 { return x + 1; }
fn f(n: u64) -> u64 { if n == 0 { return leaf(7); } return f(n - 1); }
fn main() -> u64 { return f(9998); }
@legacy;
