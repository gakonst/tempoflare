// expect: exit 42
// Unsigned / and % by a power of two compile to shr and and, * by one to shl
// (with an overflow check unless a bound proves the product fits), on
// either side: the same values as div and mul.
const S = 16;
var g: [u64; 8];
fn v(i: u64) -> u64 { return g[i & 7]; }
fn main() -> u64 {
    g[0] = 0xfedcba9876543210;
    g[1] = 0x3e8;
    g[2] = 0x1fffffffffffffff;
    g[3] = 0x3;
    g[4] = 0x7fffffffffffffff;
    g[5] = 0xffffff;
    g[6] = 0xfffffffffff;
    g[7] = 0x1;
    let x = v(0);
    let y = v(1);
    let w = v(2);
    let h = v(4);
    let a = v(5);
    let m = v(6);
    let o = v(7);
    let b = y & 1023;
    if x / 0x1 != 0xfedcba9876543210 { return 1; }
    if x / 0x2 != 0x7f6e5d4c3b2a1908 { return 2; }
    if x / 0x8 != 0x1fdb97530eca8642 { return 3; }
    if x / 0x100000000 != 0xfedcba98 { return 4; }
    if x / 0x8000000000000000 != 0x1 { return 5; }
    if x % 0x1 != 0x0 { return 6; }
    if x % 0x2 != 0x0 { return 7; }
    if x % 0x80000000 != 0x76543210 { return 8; }
    if x % 0x100000000 != 0x76543210 { return 9; }
    if x % 0x10000000000 != 0x9876543210 { return 10; }
    if x % 0x8000000000000000 != 0x7edcba9876543210 { return 11; }
    if y * 1 != 0x3e8 { return 12; }
    if 1 * y != 0x3e8 { return 13; }
    if y * 2 != 0x7d0 { return 14; }
    if 2 * y != 0x7d0 { return 15; }
    if y * 8 != 0x1f40 { return 16; }
    if 8 * y != 0x1f40 { return 17; }
    if y * 0x100000 != 0x3e800000 { return 18; }
    if 0x100000 * y != 0x3e800000 { return 19; }
    if y * 0x10000000000 != 0x3e80000000000 { return 20; }
    if 8 * (y + 1) != 0x1f48 { return 21; }
    if 16 * v(3) != 0x30 { return 22; }
    if S * y != 0x3e80 { return 23; }
    if y / S != 0x3e { return 24; }
    if y % S != 0x8 { return 25; }
    if w * 8 != 0xfffffffffffffff8 { return 26; }
    if 8 * w != 0xfffffffffffffff8 { return 27; }
    if h * 2 != 0xfffffffffffffffe { return 28; }
    if 2 * h != 0xfffffffffffffffe { return 29; }
    if a * 0x10000000000 != 0xffffff0000000000 { return 30; }
    if m * 0x100000 != 0xfffffffffff00000 { return 31; }
    if 0x100000 * m != 0xfffffffffff00000 { return 32; }
    if o * 0x8000000000000000 != 0x8000000000000000 { return 33; }
    if b * 0x100000 != 0x3e800000 { return 34; }
    if 0x100000 * b != 0x3e800000 { return 35; }
    if y + 8 * y != 0x2328 { return 36; }
    if 8 * y * 4 != 0x7d00 { return 37; }
    if x / 16 % 8 != 0x1 { return 38; }
    if (x % 0x10000) / 0x100 != 0x32 { return 39; }
    if x / 2 / 2 != 0x3fb72ea61d950c84 { return 40; }
    if v(0) % 0x1000 != 0x210 { return 41; }
    if v(1) * 0x40 != 0xfa00 { return 42; }
    if 0x40 * v(1) != 0xfa00 { return 43; }
    return 42;
}
@legacy;
