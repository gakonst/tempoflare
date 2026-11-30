// expect: exit 0
// The hidden words together: the runtime (argc, arena), the arena size
// (arena_reserve) and the carry word, with a global after them unaffected.
var g: [u64; 2];
fn main() -> u64 {
    arena_reserve(1 << 20);
    let p = arena_alloc(64);
    store64(p, 18446744073709551615);
    g[1] = 5;
    let s = adc(load64(p), 1, 0);
    if s != 0 || carry() != 1 || argc() != 1 || g[1] != 5 { return 1; }
    s = adc(g[1], 0, carry());
    if s != 6 || carry() != 0 { return 2; }
    return 0;
}
@legacy;
