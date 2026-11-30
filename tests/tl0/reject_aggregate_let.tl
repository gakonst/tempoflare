// expect: reject
struct S { a: u64, }
var s: S;
fn main() -> u64 { let x = s; return x; }
@legacy;
