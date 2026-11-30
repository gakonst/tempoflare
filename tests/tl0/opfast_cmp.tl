// expect: exit 0
// Comparisons of a local with a number, const or local compiled as cmp on
// the local itself (registers and frame slots, small and 64-bit numbers),
// and store64 / store8 values, against id().
fn id(x: u64) -> u64 { return x; }
const BIG = 0x9e3779b97f4a7c15;
var buf: [u8; 16];
fn cmps(a: u64, b: u64) -> u64 {
    let m = 0;
    if a < b { m = m | 1; }
    if a <= b { m = m | 2; }
    if a > b { m = m | 4; }
    if a >= b { m = m | 8; }
    if a == b { m = m | 16; }
    if a != b { m = m | 32; }
    return m;
}
fn main() -> u64 {
    // Many locals, so some live in frame slots.
    let a = 5;
    let b = 7;
    let c = BIG;
    let d = 0x80000000;
    let e = 0;
    let f = 1;
    let g = 2;
    let h = 3;
    let i = 0;
    let n = 0;
    while i < 3 fuel 5 {
        n = n + (a < 6) + (a <= 5) + (a > 4) + (a >= 5) + (a == 5) + (a != 6);
        n = n + (c > 0x7fffffff) + (c == BIG) + (c < BIG) + (d == 0x80000000) + (d >= 0x80000000) + (d > 0x80000000);
        n = n + (a < b) + (b < a) + (c > d) + (d < c) + (e == 0) + (f > e) + (g >= h) + (h != g);
        i = i + 1;
    }
    if n != 3 * (6 + 4 + 6) { return 1; }
    if cmps(a, b) != cmps(id(a), id(b)) || cmps(a, b) != 1 + 2 + 32 { return 2; }
    if cmps(b, a) != 4 + 8 + 32 || cmps(a, 5) != 2 + 8 + 16 { return 3; }
    let t = a < 6;
    let u = c >= BIG;
    let v = d < 1;
    if t != 1 || u != 1 || v != 0 { return 4; }
    if a < 6 && c > d && !(e > 0) { } else { return 5; }
    // store64 / store8 give the stored value.
    let p = bufaddr(buf);
    let r = store64(p, BIG);
    if r != BIG || load64(p) != BIG { return 6; }
    let q = store8(p + 1, 255);
    if q != 255 || load8(p + 1) != 255 || load8(p) != 0x15 { return 7; }
    if store64(p + 8, a + b) != 12 || load64(p + 8) != 12 { return 8; }
    return 0;
}
@legacy;
