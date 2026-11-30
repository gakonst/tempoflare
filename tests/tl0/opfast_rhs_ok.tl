// expect: exit 9
// The boundary cases of the opfast traps that must not trap.
fn main() -> u64 { let a = 5; let b = 0xfffffffffffffffe; let c = 3; let d = 60; let x = a - (b + 1) * 0; let y = 7 - (0xff & 7); return x + y + (c - (c - 3)) + (1 << (d + 3)) / 0x8000000000000000 + 0 * a; }
@legacy;
