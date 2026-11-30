// expect: exit 0
// arena_reserve(64 GiB) with MAP_NORESERVE: allocate and touch a few MiB at
// both ends of the reservation, using all of it.
fn main() -> u64 {
    if arena_reserve(64 << 30) != 0 { return 1; }
    let lo = arena_alloc(4 << 20);
    store64(lo, 11);
    store64(lo + (4 << 20) - 8, 12);
    let mid = arena_alloc((64 << 30) - (8 << 20));
    let hi = arena_alloc(4 << 20);
    if hi != mid + (64 << 30) - (8 << 20) || mid != lo + (4 << 20) { return 2; }
    let i = 0;
    while i < 1024 fuel 1024 {
        store64(hi + 4096 * i, i);
        i = i + 1;
    }
    store8(hi + (4 << 20) - 1, 255);
    if load64(lo) != 11 || load64(hi + 4096 * 1023) != 1023 || load8(hi + (4 << 20) - 1) != 255 { return 3; }
    return 0;
}
@legacy;
