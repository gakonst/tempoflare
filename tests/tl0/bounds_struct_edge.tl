// expect: trap
// Elements of 24 bytes, indexed by a local.
struct P { x: u64, y: u64, z: u64 }
var a: [P; 3];
fn f(i: u64) -> u64 { return a[i].z; }
fn main() -> u64 { a[2].z = 1; return f(2) + f(3); }
@legacy;
