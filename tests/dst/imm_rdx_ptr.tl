// A cell's pointer cached in rdx (r9 holds another cell's) survives a
// store, so the u64-immediate div and mul chains, which use rdx, got it
// back from g_ptr (whose avoid steers only a load): xor edx, edx or mul
// clobbered it and the next limb load died on SIGSEGV. gen.tl's g_ptr9
// moves it to r9.
ledger fz;
state m: map[address] u256;
state s0: u256;
op o0(p: address, q: address, a: u64, b: u128, c: u256) {
    let x1 = c;
    require x1 <= m[p] else E4;
    require x1 <= s0 else E5;
    if (a + b) <= s0 {
    }
    m[p] -= x1;
    s0 -= x1;
    if ((s0 / 1) / 3) > a * b {
    }
}
op o1(p: address, a: u64, c: u256) {
    require c <= m[p] else E4;
    require c <= s0 else E5;
    require s0 <= a else E6;
    m[p] -= c;
    s0 -= c;
    if (s0 * 3) > a {
    }
}
op o2(p: address, a: u64) {
    m[p] = a;
    s0 = a;
}
