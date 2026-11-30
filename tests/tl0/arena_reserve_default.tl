// expect: exit 0
// Without arena_reserve the arena is 16 GiB; with it before the first
// allocation, as much as reserved (the last call wins).
fn main() -> u64 {
    arena_reserve(1 << 20);
    arena_reserve(2 << 30);
    let a = arena_alloc(1 << 30);
    let b = arena_alloc(1 << 30);
    store64(b + (1 << 30) - 8, 1);
    if b != a + (1 << 30) { return 1; }
    return 0;
}
@legacy;
