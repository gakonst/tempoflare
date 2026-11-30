// expect: trap
fn main() -> u64 { arena_alloc(17179869184); arena_alloc(1); return 0; }
@legacy;
