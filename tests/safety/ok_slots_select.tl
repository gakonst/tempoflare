// Slot regions (src-tl/tl0c/own.tl): a local assigned again is followed
// when its let's initializer and every value assigned to it are (a region,
// R + any expression, the caller's slot parameter, a let-once local of
// those): it names one of those slots wherever it is read, as a branch
// per value would (bls12381_curve.tl's g1_in_subgroup: p itself or its
// normalized copy). Runs: exit 0.
var k6v: [u64; 256];

@slots(k6v, 21) const K6_T = 16;
@slots(k6v, 1) const KJ_PSL = 37;
@slots(k6v, 4, K6_T) const EH_R0 = 16;
@slots(k6v, 4, K6_T) const EH_R1 = 20;
@slots(k6v, 4, K6_T) const EH_R2 = 24;

@slots(k6v, d, a) fn k6_copy(d: u64, a: u64) -> u64 {
    let i = 0;
    while i < 4 fuel 4 {
        k6v[d * 4 + i] = k6v[a * 4 + i];
        i = i + 1;
    }
    return 0;
}

@slots(k6v, p) fn ladder(p: u64, bit: u64) -> u64 {
    let pz = EH_R2 + 1;
    let r = p;
    if bit == 1 {
        r = EH_R1;
    }
    let j = 0;
    while j < 3 fuel 3 {
        let q = EH_R0 + j;
        if j == bit {
            q = pz;
        }
        k6_copy(r, q);
        k6_copy(r + 1, EH_R1 + j);
        j = j + 1;
    }
    return 0;
}

fn main() -> u64 {
    k6v[KJ_PSL * 4] = 7;
    ladder(EH_R0, 1);
    ladder(EH_R2, 0);
    return k6v[KJ_PSL * 4] - 7;
}
@legacy;
