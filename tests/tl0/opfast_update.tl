// expect: exit 0
// x = x op E compiled on x in place, and if / while conditions that are
// chains of && or of ||, against the general path through id().
fn id(x: u64) -> u64 { return x; }
const BIG = 0x9e3779b97f4a7c15;
fn hits(a: u64, b: u64, c: u64) -> u64 {
    let n = 0;
    if a < b && b < c { n = n + 1; }
    if a < b || b < c { n = n + 2; }
    if a && b && c { n = n + 4; }
    if a || b || c { n = n + 8; }
    if (a < b || b < c) && c { n = n + 16; }
    if a < b && b < c || c == 7 { n = n + 32; }
    if !(a == b) && (b != c) { n = n + 64; }
    return n;
}
fn main() -> u64 {
    let x = 10;
    let y = 3;
    let z = 0xfedcba9876543210;
    x = x + y;
    if x != 13 { return 1; }
    x = x - 4;
    if x != 9 { return 2; }
    x = x * 3;
    if x != 27 { return 3; }
    x = x | 0x100;
    x = x & 0x1ff;
    x = x ^ 5;
    if x != 286 { return 4; }
    x = x << 4;
    x = x >> 2;
    if x != 1144 { return 5; }
    x = x + y * 2 + 1;
    if x != 1151 { return 6; }
    x = x - (y + 1);
    if x != 1147 { return 7; }
    x = x - y - 1;
    if x != 1143 { return 8; }
    x = x & y + 4;
    if x != 7 { return 9; }
    x = x ^ BIG;
    if x != (7 ^ BIG) { return 10; }
    x = x & z;
    if x != ((7 ^ BIG) & z) { return 11; }
    x = x | z;
    if x != (((7 ^ BIG) & z) | z) { return 12; }
    z = z + id(1);
    if z != 0xfedcba9876543211 { return 13; }
    x = x - x;
    if x != 0 { return 14; }
    x = x + x + 2;
    if x != 2 { return 15; }
    // A loop counter and an accumulator.
    let i = 0;
    let s = 0;
    while i < 100 && s < 1000000 fuel 200 {
        i = i + 1;
        s = s + i * i;
    }
    if i != 100 || s != 338350 { return 20; }
    let k = 0;
    while k == 0 || k < 5 fuel 10 {
        k = k + 1;
    }
    if k != 5 { return 21; }
    if hits(1, 2, 3) != 1 + 2 + 4 + 8 + 16 + 32 + 64 { return 22; }
    if hits(3, 2, 1) != 4 + 8 + 64 { return 23; }
    if hits(0, 0, 7) != 2 + 8 + 16 + 32 { return 24; }
    if hits(0, 0, 0) != 0 { return 25; }
    return 0;
}
@legacy;
