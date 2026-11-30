// expect: trap
// A sum with an expression term 2^k * (e) (gen.tl t0_lx_at) when nothing
// proves its +: no lea, and the product's check still traps (e is near
// 2^64 here).
fn main() -> u64 {
    let z = argc() & 7;
    let big = wsub(0, argc());
    let a = z + 2 * (big | 1) + 5;
    return a & 1;
}
@legacy;
