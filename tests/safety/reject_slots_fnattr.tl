// As reject_slots_attr.tl, for a function's slot parameters.
// Expected: tl0c: error 60 line 6 (no array k6w)
var k6v: [u64; 256];
var k6n: u64;
@slots(k6v, 4) const K6_T = 16;
@slots(k6w, d) fn k6_set(d: u64) -> u64 {
    k6v[d * 4] = 1;
    return 0;
}

fn main() -> u64 {
    k6_set(K6_T);
    return k6v[K6_T * 4] + k6n - 1;
}
@legacy;
