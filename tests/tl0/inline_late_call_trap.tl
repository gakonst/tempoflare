// expect: trap
// A real call inside the inlined body of a later function runs one level
// deeper than the body: wrap (inlined into f at 10000) calls real at
// 10001, which traps. real comes after wrap, so wrap's body calls it.
fn main() -> u64 { return f(9997); }
fn f(n: u64) -> u64 { if n == 0 { return wrap(7); } return f(n - 1); }
@total fn wrap(x: u64) -> u64 { return real(x); }
@total fn real(x: u64) -> u64 { return wadd(x, 1); }
@legacy;
