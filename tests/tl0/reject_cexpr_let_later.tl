// expect: reject
fn main() -> u64 { let x: [u8; Q + 1] = 0; return x; } const Q = 1;
@legacy;
