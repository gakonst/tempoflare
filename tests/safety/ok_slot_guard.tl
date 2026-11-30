// Prover coverage: a guard on a slot parameter clears the a * 8 + k index
// (ct_fe_add style), and | and ^ keep an interval. Runs: exit 0.
const SLOTS = 4;
var skf: [u64; 32];
var t8: [u64; 8];
@total fn fe(a: u64, k0: u64, x: u64) -> u64 {
    if a >= SLOTS { return 0; }
    let k = k0 & 7;
    let v = skf[a * 8 + k];
    let w = t8[(x & 3) | 4];
    let y = t8[(x & 3) ^ 4];
    return wadd(v, wadd(w, y));
}
fn main() -> u64 { return fe(1, 2, 3); }
@legacy;
