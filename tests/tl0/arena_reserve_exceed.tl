// expect: trap
fn main() -> u64 {
    arena_reserve(64 << 30);
    arena_alloc(64 << 30);
    arena_alloc(8);
    return 0;
}
@legacy;
