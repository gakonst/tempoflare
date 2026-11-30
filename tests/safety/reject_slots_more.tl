// Slot arguments that bypass the regions (src-tl/tl0c/own.tl), each its own
// violation: R + a const past R's slots (98), a literal passed on by a
// function with its own slot parameters (99), a local shadowed in a closed
// block (the outer binding is a raw slot: 99), and a let chain deeper than
// the check follows (100).
// Expected: tl0c: error 98 line 29 (EH_R0 + EH_N, EH_N = R's 4 slots);
// check0 also lists 99 at lines 30 and 40 and 100 at line 50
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

@slots(k6v, d) fn k6_two(d: u64) -> u64 {
    k6_copy(d, EH_R0 + EH_N); // <- error
    k6_copy(d, 37);
    return 0;
}

fn ladder(c: u64) -> u64 {
    let x = 37;
    if c > 0 {
        let x = EH_R0;
        k6_copy(x, EH_R1);
    }
    k6_copy(x, EH_R1);
    let y1 = EH_R0;
    let y2 = y1;
    let y3 = y2;
    let y4 = y3;
    let y5 = y4;
    let y6 = y5;
    let y7 = y6;
    let y8 = y7;
    let y9 = y8;
    k6_copy(y9, EH_R1);
    return 0;
}

fn main() -> u64 {
    k6v[KJ_PSL * 4] = 7;
    k6_two(EH_R1);
    ladder(1);
    return k6v[KJ_PSL * 4] - 7;
}
@legacy;
