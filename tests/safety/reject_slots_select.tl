// Slot regions (src-tl/tl0c/own.tl): a local assigned again is followed
// only when every value it takes is: here one is a region of another
// array (99, as that region passed as is), and one is a local that is
// itself assigned again (followed one level only: 100).
// Expected: tl0c: error 99 line 33 (check0 also lists line 34)
var k6v: [u64; 256];
var fe: [u64; 256];

@slots(k6v, 21) const K6_T = 16;
@slots(k6v, 4, K6_T) const EH_R0 = 16;
@slots(k6v, 4, K6_T) const EH_R1 = 20;
@slots(fe, 4) const FE_T = 16;

@slots(k6v, d, a) fn k6_copy(d: u64, a: u64) -> u64 {
    let i = 0;
    while i < 4 fuel 4 {
        k6v[d * 4 + i] = k6v[a * 4 + i];
        i = i + 1;
    }
    return 0;
}

fn ladder(bit: u64) -> u64 {
    let r = EH_R0;
    let s = EH_R0;
    let t = EH_R1;
    if bit == 1 {
        r = FE_T;
        s = EH_R1;
        t = s;
    }
    // r may be fe's FE_T; t may be s, which is not let once.
    k6_copy(r, EH_R1);
    k6_copy(t, EH_R1);
    return 0;
}

fn main() -> u64 {
    ladder(1);
    return 0;
}
@legacy;
