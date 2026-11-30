// expect: exit 42
// store64_nt(a, v) is one movnti (the 8 bytes at a, past the caches) and
// returns v; sfence() orders it before later stores and returns 0. A
// proven + C folds into the movnti's displacement; checked code proves the
// address inside a @span like store64.
@total @span(p, 64) fn nt(p: u64, v: u64) -> u64 {
    store64_nt(p + 8, v);
    store64_nt(p + 56, wadd(v, 1));
    sfence();
    return load64(p + 8) + 0;
}
var buf: [u8; 64];
fn main() -> u64 {
    let p = bufaddr(buf);
    if store64_nt(p, 0x1122334455667788) != 0x1122334455667788 { return 1; }
    if sfence() != 0 { return 2; }
    if load64(p) != 0x1122334455667788 || load8(p) != 0x88 { return 3; }
    if nt(p, 41) != 41 || load64(p + 56) != 42 { return 4; }
    return load64(p + 56);
}
