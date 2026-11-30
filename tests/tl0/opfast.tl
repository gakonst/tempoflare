// expect: exit 0
// The binary-operator fast paths (a right operand S1 op S2 computed in rcx,
// rotations as rol, comparisons and mul against a local, && and || on a
// comparison's flags, a store's value reused, x & 0xffffffff of a local)
// against the same expressions forced through the general path by id().
fn id(x: u64) -> u64 { return x; }
const BIG = 0x9e3779b97f4a7c15;
fn main() -> u64 {
    let a = 0xfedcba9876543210;
    let b = 0x0123456789abcdef;
    let c = 77;
    let s = 5;
    // S1 op S2 on the right.
    if (a ^ (b >> 3)) != (a ^ id(b >> 3)) { return 1; }
    if (a - (b >> 9)) != (a - id(b >> 9)) { return 2; }
    if (a | b << 4) != (a | id(b << 4)) { return 3; }
    if (a - (c + 3)) != a - id(c + 3) { return 4; }
    if (a - (c - 3)) != a - id(c - 3) { return 5; }
    if (b < (a & 0xffffffff)) != (b < id(a & 0xffffffff)) { return 6; }
    if (c << (s + 2)) != 9856 { return 7; }
    if (c >> (s - 3)) != 19 { return 8; }
    if (a - (b & BIG)) != a - id(b & BIG) { return 9; }
    if (a ^ (b | BIG)) != (a ^ id(b | BIG)) { return 10; }
    if (a - (b ^ c)) != a - id(b ^ c) { return 11; }
    if (a - (b - c)) != a - id(b - c) { return 12; }
    if id(a) - (b ^ c) != a - id(b ^ c) { return 13; }
    // Precedence: what binds tighter after the operand stays with it.
    if (c | s & 3 ^ 8) != (c | ((s & 3) ^ 8)) { return 14; }
    if (c - s - 3) != 69 { return 15; }
    if (c | s & 3 + 1) != (c | (s & 4)) { return 16; }
    if (id(c) | s << 2 + 1) != (77 | 40) { return 17; }
    // Rotations.
    if ((a << 13) | (a >> 51)) != rotl(a, 13) { return 20; }
    if ((a >> 51) | (a << 13)) != rotl(a, 13) { return 21; }
    if ((a << 1) ^ (a >> 63)) != rotl(a, 1) { return 22; }
    if ((a << 63) + (a >> 1)) != rotl(a, 63) { return 23; }
    if ((b << 36) | (b >> 28)) != rotr(b, 28) { return 24; }
    if (((a << 13) | (a >> 50)) == rotl(a, 13)) { return 25; }
    if ((a << 1) | (a >> 63) & 0) != (a << 1) { return 26; }
    if ((c << 1) | (c >> 63) + 1) != (154 | 1) { return 27; }
    if (b ^ ((a << 8) | (a >> 56))) != (b ^ rotl(a, 8)) { return 28; }
    // Comparisons with a local on the left and a value on the right.
    if (c < id(77)) || (c > id(77)) || !(c <= id(77)) || !(c >= id(77)) || !(c == id(77)) || (c != id(77)) { return 30; }
    if !(c < id(78)) || (c > id(78)) || !(c <= id(78)) || (c >= id(78)) { return 31; }
    if (c < id(76)) || !(c > id(76)) || (c <= id(76)) || !(c >= id(76)) { return 32; }
    let t = c < id(78);
    if t != 1 { return 33; }
    // mul against a local.
    if c * id(3) != 231 || id(3) * c != 231 || c * s != 385 { return 40; }
    let m = 0x100000000;
    if m * id(0xffffffff) != 0xffffffff00000000 { return 41; }
    // && and || values and branches.
    let v = c < s || s < c;
    if v != 1 { return 50; }
    v = c < s && s < c;
    if v != 0 { return 51; }
    v = s < c && c;
    if v != 1 { return 52; }
    v = s > c || 0;
    if v != 0 { return 53; }
    if !(s < c && b < a) { return 54; }
    // A stored value reused, across a loop head and a join.
    let i = 0;
    let n = 0;
    while i < 10 fuel 20 {
        i = i + 1;
        n = n + i;
    }
    if n != 55 || i != 10 { return 60; }
    let j = 3;
    if id(c) == 77 { j = 4; } else { j = 5; }
    if j != 4 { return 61; }
    j = j * 2;
    if j != 8 { return 62; }
    // x & 0xffffffff of a local.
    if (a & 0xffffffff) != 0x76543210 { return 70; }
    let lo = BIG & 0xffffffff;
    if lo != 0x7f4a7c15 { return 71; }
    // adc / sbb with a number carry-in.
    if adc(a, b, 0) != wadd(a, b) || carry() != 0 { return 80; }
    if adc(a, a, 1) != wadd(wadd(a, a), 1) || carry() != 1 { return 81; }
    if sbb(c, s, 1) != 71 || carry() != 0 { return 82; }
    if sbb(s, c, 0) != wsub(s, c) || carry() != 1 { return 83; }
    if adc(0xffffffffffffffff, 0, 1) != 0 || carry() != 1 { return 84; }
    if sbb(0, 0, 1) != 0xffffffffffffffff || carry() != 1 { return 85; }
    return 0;
}
@legacy;
