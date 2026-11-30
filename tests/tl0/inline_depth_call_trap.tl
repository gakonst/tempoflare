// expect: trap
// A real call inside an inlined body runs one level deeper than the body:
// wrap (inlined at 10000) calls real at 10001, which traps.
fn wrap(x: u64) -> u64 { return real(x); }
fn f(n: u64) -> u64 { if n == 0 { return wrap(7); } return f(n - 1); }
fn real(x: u64) -> u64 { return x + 1; }
fn main() -> u64 { return f(9997); }
@legacy;
