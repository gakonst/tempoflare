@trusted("passes its 32-byte word cell") fn w_store4(d: u64, l0: u64, l1: u64, l2: u64, l3: u64) -> u64 {
    return w_store4_s(d, l0, l1, l2, l3);
}
@span(d, 32) fn w_store4_s(d: u64, l0: u64, l1: u64, l2: u64, l3: u64) -> u64 {
    store64(d, l0);
    store64(d + 8, l1);
    store64(d + 16, l2);
    store64(d + 24, l3);
    return 0;
}
@trusted("passes its three 32-byte word cells") fn w_add_c(d: u64, a: u64, b: u64) -> u64 {
    return w_add_c_s(d, a, b);
}
@span(d, 32, a, 32, b, 32) fn w_add_c_s(d: u64, a: u64, b: u64) -> u64 {
    let a0 = load64(a);
    let a1 = load64(a + 8);
    let a2 = load64(a + 16);
    let a3 = load64(a + 24);
    let b0 = load64(b);
    let b1 = load64(b + 8);
    let b2 = load64(b + 16);
    let b3 = load64(b + 24);
    let r0 = wadd(a0, b0);
    let c = r0 < a0;
    let s1 = wadd(a1, b1);
    let c1 = s1 < a1;
    let r1 = wadd(s1, c);
    c = c1 | (r1 < s1);
    let s2 = wadd(a2, b2);
    let c2 = s2 < a2;
    let r2 = wadd(s2, c);
    c = c2 | (r2 < s2);
    let s3 = wadd(a3, b3);
    let c3 = s3 < a3;
    let r3 = wadd(s3, c);
    c = c3 | (r3 < s3);
    w_store4(d, r0, r1, r2, r3);
    return c;
}
