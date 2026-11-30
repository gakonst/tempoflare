// @effect is a pass over every function: a @trusted caller of an @effect
// function still needs the @effect or the @grant (trust skips proofs, not
// effects).
// Expected: tl0c: error 90 line 12
var pool: [u64; 8];
@effect(final) fn mp_seen(s: u64) -> u64 {
    pool[s & 7] = 0;
    return 0;
}
@trusted("audited elsewhere")
fn vt_apply(s: u64) -> u64 {
    return mp_seen(s);
}
fn main() -> u64 {
    pool[1] = 7;
    vt_apply(1);
    return pool[1];
}
@legacy;
