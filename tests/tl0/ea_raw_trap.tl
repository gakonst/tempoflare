// expect: trap
// store8 through [base + index + disp] (gen.tl t0_am_store) still traps on
// a value above 255: the address is proven, the value is not.
var buf: [u8; 64];

@span(p, 64) fn w8(p: u64, i: u64, v: u64) -> u64 {
    if i >= 32 {
        return 0;
    }
    store8(p + i + 1, v);
    return load8(p + 2 * i + 3);
}

fn main() -> u64 {
    let q = bufaddr(buf);
    w8(q, 3, 255);
    w8(q, 5, 0);
    w8(q, 7, 256);
    return 0;
}
@legacy;
