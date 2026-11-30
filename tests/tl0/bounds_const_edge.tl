// expect: trap
// A constant index at the length.
const N = 4;
var a: [u64; N];
fn main() -> u64 { return a[N]; }
@legacy;
