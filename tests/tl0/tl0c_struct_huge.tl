// expect: error tl0c: error 25 line 3
// A struct past 1 TiB is error 25, as an array is.
struct S { a: [u8; 1099511627776], b: u64 }
fn main() -> u64 { return 0; }
@legacy;
