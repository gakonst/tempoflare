// Slot arguments the check follows (src-tl/tl0c/own.tl): a let bound
// before a nested block, R + any expression, plain arguments beside the
// slot ones, slot arguments after a call with commas, and R + K where K is
// divided (only R + K with K alone is 98).
var k6v: [u64; 256];

// secp256k1.tl: the point temporaries, scratch inside each caller's calls.
@slots(k6v, 21) const K6_T = 16;
// secp256k1_jit.tl: p, n and the argument words, kept across calls.
@slots(k6v, 1) const KJ_PSL = 37;
// secp256k1_ecdh.tl: the ladder's points, parts of the temporaries.
@slots(k6v, 4, K6_T) const EH_R0 = 16;
@slots(k6v, 4, K6_T) const EH_R1 = 20;
const EH_N = 4;
// d = a, slots of k6v (four limbs each).
@slots(k6v, d, a) fn k6_copy(d: u64, a: u64) -> u64 {
    let i = 0;
    while i < 4 fuel 4 {
        k6v[d * 4 + i] = k6v[a * 4 + i];
        i = i + 1;
    }
    return 0;
}

// Slot d of k6v, then n plain words.
@slots(k6v, d) fn k6_fill(n: u64, d: u64, w: u64) -> u64 {
    k6v[d * 4] = n + w;
    return 0;
}

fn k6_max(a: u64, b: u64) -> u64 {
    if a > b {
        return a;
    }
    return b;
}

fn ladder(c: u64) -> u64 {
    let x = EH_R0 + 1;
    if c > 0 {
        k6v[0] = c;
    }
    k6_copy(x, EH_R1);
    k6_copy(EH_R0 + c % 2 + 1, EH_R1);
    k6_fill(k6_max(c, 2), EH_R1, c * 3);
    k6_copy(EH_R0 + EH_N / 2, EH_R1 + 3);
    return 0;
}

fn main() -> u64 {
    k6v[KJ_PSL * 4] = 7;
    ladder(1);
    return k6v[KJ_PSL * 4] - 7;
}
@legacy;
