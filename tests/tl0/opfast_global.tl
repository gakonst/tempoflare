// expect: exit 0
// Global u64 and u8 scalars read and written as [disp32]: as values, as
// right operands of every operator kind, compared with locals, and stored
// (a u8 above 255 traps in opfast_global_trap).
fn id(x: u64) -> u64 { return x; }
var g: u64;
var h: u64;
var b: u8;
var arr: [u64; 4];
fn bump() -> u64 {
    g = g + 1;
    return g;
}
fn main() -> u64 {
    g = 0xfedcba9876543210;
    h = 3;
    b = 200;
    arr[1] = 9;
    let x = 10;
    if g != 0xfedcba9876543210 || h != 3 || b != 200 { return 1; }
    if id(x) + h != 13 || id(x) - h != 7 || id(x) * h != 30 || id(x) / h != 3 || id(x) % h != 1 { return 2; }
    if (id(x) & b) != (10 & 200) || (id(x) | b) != (10 | 200) || (id(x) ^ h) != 9 { return 3; }
    if id(x) << h != 80 || id(x) >> h != 1 || x << h != 80 { return 4; }
    if x + b != 210 || x * b != 2000 || b - x != 190 { return 5; }
    if (x < h) || !(x > h) || !(x >= b - 190) || !(h <= x) || (x == h) || !(b != h) { return 6; }
    if (id(1) < g) != 1 || (id(1) == b) != 0 { return 7; }
    // A call between the left operand and a global reads the global after.
    g = 5;
    if g + bump() != 11 { return 8; }
    if bump() + g != 14 { return 9; }
    b = 255;
    b = b - 5;
    if b != 250 || arr[1] + h != 12 { return 10; }
    h = h * h;
    if h != 9 { return 11; }
    return 0;
}
@legacy;
