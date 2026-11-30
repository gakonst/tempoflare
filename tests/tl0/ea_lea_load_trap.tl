// expect: trap
// A raw load whose index is an expression 2^k * (e) (gen.tl t0_am_at) when
// nothing proves the address's sum: it is formed by the operators, and the
// product's check still traps (e is near 2^64 here).
var buf: [u8; 64];

fn main() -> u64 {
    let q = bufaddr(buf);
    let big = wsub(0, argc());
    let s = load64(q + 8 * (big | 1));
    return s & 1;
}
@legacy;
