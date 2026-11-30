// Slot regions (src-tl/tl0c/own.tl): the fixed layout of the past bug in
// reject_slots_part.tl: the ladder's slots are parts of the point
// temporaries 16..36 and the JIT keeps 37..39. Runs: exit 0.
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
// d = a, slots of k6v (four limbs each).
@slots(k6v, d, a) fn k6_copy(d: u64, a: u64) -> u64 {
    let i = 0;
    while i < 4 fuel 4 {
        k6v[d * 4 + i] = k6v[a * 4 + i];
        i = i + 1;
    }
    return 0;
}

// Followed slot arguments: the caller's own slot parameters (+ anything),
// R + an expression, and locals let once from those.
@slots(k6v, d, a) fn k6_copy2(d: u64, a: u64) -> u64 {
    k6_copy(d, a);
    k6_copy(d + 1, a + 1);
    return 0;
}

fn ladder() -> u64 {
    k6_copy(EH_R1, EH_R0);
    k6_copy(EH_R1 + 2, EH_R0 + 2);
    k6_copy(EH_X, EH_R1);
    let j = 0;
    while j < 2 fuel 2 {
        let r = EH_R0 + j;
        k6_copy2(r, EH_R1 + j);
        j = j + 1;
    }
    return 0;
}

// A second array's slots: secp256k1.tl's skf (eight 32-bit limbs a slot).
var skf: [u64; 64];
@slots(skf, 1) const SK_ONE = 3;
@slots(k6v, d, skf, s) fn k6_from32(d: u64, s: u64) -> u64 {
    k6v[d * 4] = skf[s * 8] | (skf[s * 8 + 1] << 32);
    return 0;
}

// A computed slot that only an audit can vouch for: counted, not rejected.
@trusted("c & 1 picks slot 16 or 19, both inside k6v")
fn k6_pick(c: u64) -> u64 {
    k6_copy(EH_X, 16 + 3 * (c & 1));
    return 0;
}

fn main() -> u64 {
    k6v[KJ_PSL * 4] = 7;
    skf[SK_ONE * 8] = 1;
    k6_from32(EH_X, SK_ONE);
    k6_pick(1);
    ladder();
    return k6v[KJ_PSL * 4] - 7;
}
@legacy;
