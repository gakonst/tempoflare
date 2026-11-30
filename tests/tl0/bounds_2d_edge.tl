// expect: trap
// The inner index of a[i][j].
var a: [[u64; 3]; 2];
fn f(i: u64, j: u64) -> u64 { return a[i][j]; }
fn main() -> u64 { return f(1, 2) + f(1, 3); }
@legacy;
