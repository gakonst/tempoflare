// expect: exit 42
// A call that is a whole statement drops its value (gen.tl t0_void_at):
// an inlined body's lone return values and prefetch's result cost no code,
// while its other work (stores, nested calls, traps) still runs, and the
// value of the same call used in an expression is kept.
var g: u64;
fn put(v: u64) -> u64 {
    g = g + v;
    return 7;
}
fn two(v: u64) -> u64 {
    if v > 100 {
        return put(v);
    }
    put(v);
    return v;
}
fn main() -> u64 {
    let b = arena_alloc(64);
    store64(b, 5);
    prefetch(b);
    put(10);
    two(3);
    two(200);
    let k = put(1) + two(4) + prefetch(b);
    if g != 218 || k != 11 {
        return 1;
    }
    return 42 + load64(b) * 0;
}
@legacy;
