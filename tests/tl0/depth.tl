// expect: trap
fn f(n: u64) -> u64 { return f(n + 1); } fn main() -> u64 { return f(0); }
@legacy;
