// expect: trap
fn main() -> u64 { mprotect(1, 4096, 5); return 0; }
@legacy;
