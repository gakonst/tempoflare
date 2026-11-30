// expect: trap
fn main() -> u64 { arena_alloc(18446744073709551615); return 0; }
@legacy;
