// expect: exit 8
// A leaf defined after its caller, inlined at the deepest depth allowed
// (10000: main 1, f(9997) 2, f(0) 9999, leaf 10000), runs.
fn main() -> u64 { return f(9997); }
fn f(n: u64) -> u64 { if n == 0 { return leaf(7); } return f(n - 1); }
@total fn leaf(x: u64) -> u64 { return wadd(x, 1); }
@legacy;
