// expect: trap
// One deeper, the depth guard of a leaf defined after its caller and
// inlined there (10001) traps as its call did.
fn main() -> u64 { return f(9998); }
fn f(n: u64) -> u64 { if n == 0 { return leaf(7); } return f(n - 1); }
@total fn leaf(x: u64) -> u64 { return wadd(x, 1); }
@legacy;
