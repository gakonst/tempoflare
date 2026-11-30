// Past bug, the use form: slot numbers that bypass the regions. A raw slot
// (37) or a const no region owns passed as a k6v slot is 94, and R + K past
// R's slots is 93.
// Expected: tl0c: error 99 line 30 (a raw slot passed to k6_copy);
// check0 also lists 99 at line 31 (EH_TMP owns no slots) and 98 at line 32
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
@slots(k6v, 1, K6_T) const EH_X = 36;
const EH_TMP = 37;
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
    k6_copy(37, EH_R0); // <- error
    k6_copy(EH_TMP, EH_R0);
    k6_copy(EH_R1 + 3, EH_R0);
    return 0;
}

fn main() -> u64 {
    k6v[KJ_PSL * 4] = 7;
    ladder();
    return k6v[KJ_PSL * 4] - 7;
}
@legacy;
