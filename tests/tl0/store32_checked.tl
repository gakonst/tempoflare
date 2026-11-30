// expect: exit 42
// In checked code load32 and store32 are raw sites like load64 and store64,
// proven inside a @span; a store32 value the checker bounds below 2^32
// compiles without its trap, and a load32 is known below 2^32.
@total @span(p, 16) fn put(p: u64, v: u64) -> u64 {
    store32(p + 12, v & 0xffffffff);
    return load32(p + 12) + 0;
}
@total @span(p, 16) fn back(p: u64) -> u64 {
    let x = load32(p + 12);
    let y = x + 4294967295;
    return wsub(y, 4294967295);
}
var buf: [u8; 16];
fn main() -> u64 {
    if put(bufaddr(buf), 0x50000002a) != 42 { return 1; }
    if back(bufaddr(buf)) != 42 { return 2; }
    return 42;
}
