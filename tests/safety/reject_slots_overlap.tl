// Past bug, the owner form: the ECDH ladder declares its own scratch
// region 16..39, which overlaps the JIT's p, n and argument words.
// Expected: tl0c: error 96 line 12 (EH_AREA overlaps KJ_PSL)
var k6v: [u64; 256];

// secp256k1.tl: the point temporaries, scratch inside each caller's calls.
@slots(k6v, 21) const K6_T = 16;
// secp256k1_jit.tl: p, n and the argument words, kept across calls.
@slots(k6v, 1) const KJ_PSL = 37;
@slots(k6v, 1) const KJ_NSL = 38;
@slots(k6v, 1) const KJ_W = 39;
@slots(k6v, 24) const EH_AREA = 16; // <- error
@slots(k6v, 3, EH_AREA) const EH_R0 = 16;
@slots(k6v, 3, EH_AREA) const EH_R1 = 19;
@slots(k6v, 1, EH_AREA) const EH_X = 36;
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
