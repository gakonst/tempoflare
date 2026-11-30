// Slot regions (src-tl/tl0c/own.tl): a slot argument the check cannot
// follow is 100 outside @trusted functions: here a local assigned twice,
// once a value no region names (a local assigned only regions is
// followed: ok_slots_select.tl), and a slot computed from a loop counter
// with no region named.
// Expected: tl0c: error 100 line 31 (check0 also lists line 33)
var k6v: [u64; 256];

@slots(k6v, 21) const K6_T = 16;
@slots(k6v, 3, K6_T) const EH_R0 = 16;
@slots(k6v, 3, K6_T) const EH_R1 = 19;
@slots(k6v, 1) const KJ_PSL = 37;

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
    if bit == 1 {
        r = 3 * bit;
    }
    let j = 0;
    while j < 3 fuel 3 {
        // r is EH_R0 or 3: no region names 3.
        k6_copy(r, EH_R1 + j);
        // 16 + 7 j reaches KJ_PSL at j = 3 (were the loop one longer).
        k6_copy(EH_R1, 16 + 7 * j);
        j = j + 1;
    }
    return 0;
}

fn main() -> u64 {
    k6v[KJ_PSL * 4] = 7;
    ladder(1);
    return k6v[KJ_PSL * 4] - 7;
}
@legacy;
