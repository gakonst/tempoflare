// expect: exit 210
// Checks the safety pass proves compile without their test (gen.tl
// t0_pvop, t0_pv_call): a store8 value at most 255, shift, sar and rotl
// counts at most 63, a divisor at least 1, all from @pre; main is
// unchecked, so both @pre are checked on entry instead.
@span(b, 8) @pre(k <= 255) fn put(b: u64, k: u64) -> u64 {
    store8(b, k);
    return load8(b);
}
@pre(s <= 63 && d >= 1) fn ops(x: u64, s: u64, d: u64) -> u64 {
    return ((x << s) >> s) / d ^ (x % d) ^ sar(x, s) ^ rotl(x, s);
}
@trusted("t") fn main() -> u64 {
    let a = argc();
    let b = arena_alloc(8);
    if put(b, 200 + a) != 201 {
        return 1;
    }
    return ops(1000 + a, 3 + a, 7 + a) & 255;
}
