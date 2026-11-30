// A @slots attribute names its array first: a name that is no global
// array is a compile error (60), for a region as for a function.
// Expected: tl0c: error 60 line 6 (no array k6w)
var k6v: [u64; 256];
var k6n: u64;
@slots(k6w, 4) const K6_T = 16;

fn main() -> u64 {
    k6v[K6_T] = 1;
    return k6v[K6_T] + k6n - 1;
}
@legacy;
