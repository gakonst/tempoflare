// expect: reject
// Intrinsic names are reserved (error 19), post-seed ones included.
fn rotl(a: u64, b: u64) -> u64 { return a + b; }
fn main() -> u64 { return rotl(3, 4); }
@legacy;
