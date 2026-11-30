// expect: trap
fn main() -> u64 {
    arena_reserve(4096);
    arena_alloc(4096);
    arena_alloc(8);
    return 0;
}
@legacy;
