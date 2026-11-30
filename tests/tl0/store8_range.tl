// expect: trap
fn main() -> u64 { store8(arena_alloc(8), 256); return 0; }
@legacy;
