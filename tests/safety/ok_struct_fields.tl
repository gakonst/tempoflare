// Field types through struct lookups: a.w is [u64; 4] (indexed under
// i < 4), bb.b is u8 (an index into 256 elements) and bb.v is [u64; 256].
// A and B have different field counts, so a lookup in the wrong struct's
// fields finds no field. The rule mutation test (the struct check
// inverted, or the fields of the wrong struct) rejected this. Runs: exit 0.
struct A { x: u64, w: [u64; 4] }
struct B { b: u8, c: u64, v: [u64; 256] }
var a: A;
var bb: B;
var t: [u64; 256];

fn f(i: u64) -> u64 {
    if i < 4 {
        return a.w[i] ^ t[bb.b] ^ bb.v[bb.b];
    }
    return 0;
}

fn main() -> u64 {
    return f(1);
}
