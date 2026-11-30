// expect: exit 3
// The boundary cases of the update traps that must not trap.
fn main() -> u64 { let x = 0xfffffffffffffffe; let y = 1; x = x + y; x = x - 0xffffffffffffffff; let a = 0; let b = 0; if a == 1 && b - 1 == 0 { return 1; } if a == 0 || b - 1 == 0 { x = x + 3; } return x; }
@legacy;
