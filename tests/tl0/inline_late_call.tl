// expect: exit 8
// The deepest depth allowed for a real call inside the inlined body of a
// later function: wrap inlined into f(0) at 9999, real called at 10000.
fn main() -> u64 { return f(9996); }
fn f(n: u64) -> u64 { if n == 0 { return wrap(7); } return f(n - 1); }
@total fn wrap(x: u64) -> u64 { return real(x); }
@total fn real(x: u64) -> u64 { return wadd(x, 1); }
@legacy;
