// Past bug: the constant-time ECDH ladder took k6v slots 16..39 as the
// point temporaries' scratch and cleared slot 37, which secp256k1_jit.tl
// keeps p in; the next ecrecover's inversion never finished. With the
// temporaries' region 16..36, a ladder slot at 37 is outside it.
// Expected: tl0c: error 97 line 17 (EH_X is not inside K6_T)
var k6v: [u64; 256];

// secp256k1.tl: the point temporaries, scratch inside each caller's calls.
@slots(k6v, 21) const K6_T = 16;
// secp256k1_jit.tl: p, n and the argument words, kept across calls.
@slots(k6v, 1) const KJ_PSL = 37;
@slots(k6v, 1) const KJ_NSL = 38;
@slots(k6v, 1) const KJ_W = 39;
// secp256k1_ecdh.tl: the ladder's points, parts of the temporaries.
@slots(k6v, 3, K6_T) const EH_R0 = 16;
@slots(k6v, 3, K6_T) const EH_R1 = 19;
@slots(k6v, 1, K6_T) const EH_X = 37; // <- error
// d = a, slots of k6v (four limbs each).
@slots(k6v, d, a) fn k6_copy(d: u64, a: u64) -> u64 {
    let i = 0;
    while i < 4 fuel 4 {
        k6v[d * 4 + i] = k6v[a * 4 + i];
        i = i + 1;
    }
    return 0;
}

fn ladder() -> u64 {
    k6_copy(EH_R1, EH_R0);
    k6_copy(EH_R1 + 2, EH_R0 + 2);
    k6_copy(EH_X, EH_R1);
    return 0;
}

fn main() -> u64 {
    k6v[KJ_PSL * 4] = 7;
    ladder();
    return k6v[KJ_PSL * 4] - 7;
}
@legacy;
