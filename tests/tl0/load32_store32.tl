// expect: exit 42
// load32(a) and store32(a, v): one 4-byte mov each, little-endian, the
// bytes around untouched; [p + C] folds into the access; store32 returns v.
var buf: [u8; 64];
fn main() -> u64 {
    let p = bufaddr(buf);
    let i = 0;
    while i < 64 fuel 64 {
        store8(p + i, 0xee);
        i = i + 1;
    }
    if store32(p + 4, 0x11223344) != 0x11223344 { return 1; }
    if load8(p + 3) != 0xee || load8(p + 8) != 0xee { return 2; }
    if load8(p + 4) != 0x44 || load8(p + 7) != 0x11 { return 3; }
    if load32(p + 4) != 0x11223344 { return 4; }
    if load64(p) != 0x11223344eeeeeeee { return 5; }
    store32(p + 8, 0xffffffff);
    if load32(p + 8) != 0xffffffff || load8(p + 12) != 0xee { return 6; }
    store32(p + 8, 0);
    if load64(p + 8) != 0xeeeeeeee00000000 { return 7; }
    // a computed address and value
    let k = 3;
    store32(p + k * 4 + 16, load32(p + 4) + 1);
    if load32(p + 28) != 0x11223345 { return 8; }
    // a 32-bit read of the top half of a word
    store64(p + 32, 0x0102030405060708);
    if load32(p + 36) != 0x01020304 || load32(p + 32) != 0x05060708 { return 9; }
    return 42;
}
@legacy;
