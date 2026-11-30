// expect: exit 5
var x: [u64; 2]; fn f(x: u64) -> u64 { let y = x; x[1] = 3; let x = y + 1; return x + x[1]; } fn main() -> u64 { return f(1); }
@legacy;
