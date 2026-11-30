// @range(N) on a var: every element is at most N, so 32-bit limbs added in
// a @total function cannot overflow; every store must keep the promise.
// Runs: exit 0.
@range(4294967295) var limb: [u64; 8];
@total fn addl(i: u64, j: u64) -> u64 {
    if i >= 8 || j >= 8 { return 0; }
    let s = limb[i] + limb[j];
    limb[i] = s & 4294967295;
    return s >> 32;
}
fn main() -> u64 { limb[0] = 5; return addl(0, 1); }
@legacy;
