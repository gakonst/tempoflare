// expect: trap
fn main() -> u64 {
    arena_alloc(8);
    arena_reserve(4096);
    return 0;
}
@legacy;
