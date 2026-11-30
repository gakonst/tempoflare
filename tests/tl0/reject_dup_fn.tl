// expect: reject
fn f() -> u64 { return 0; } fn f() -> u64 { return 1; } fn main() -> u64 { return f(); }
@legacy;
