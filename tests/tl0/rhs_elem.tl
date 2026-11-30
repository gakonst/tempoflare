// expect: exit 42
// A global element as a binary operator's right operand (x op g[i], i a
// number, const or local) is loaded straight into rcx: the same values as
// the pushed form for every operator, u64 and u8 elements, constant and
// local indexes, locals in registers and in the frame, and inlined bodies.
const N = 8;
var a: [u64; N];
var b: [u8; 16];
var big: [u64; 300];
fn at(i: u64) -> u64 { return 100 + a[i]; }
fn main() -> u64 {
    let i = 0;
    while i < N fuel N {
        a[i] = i * 3 + 1;
        b[i] = 200 + i;
        i = i + 1;
    }
    big[299] = 7;
    let k = 5;
    let s = 0;
    // u64: + - & | ^ * / % << >> and the comparisons, k as the index
    if (1000 + a[k]) != 1016 { return 1; }
    if (1000 - a[k]) != 984 { return 2; }
    if (0xff & a[k]) != 16 || (1 | a[k]) != 17 || (3 ^ a[k]) != 19 { return 3; }
    if (2 * a[k]) != 32 || (160 / a[k]) != 10 || (35 % a[k]) != 3 { return 4; }
    if (1 << a[2]) != 128 || (1024 >> a[2]) != 8 { return 5; }
    if (16 == a[k]) == 0 || (15 < a[k]) == 0 || (17 <= a[k]) || (a[1] > a[k]) { return 6; }
    // constant and const indexes, and the last element
    if (wadd(s, 1) + a[3]) != 11 || (s + a[N - 1]) != 22 || (s + big[299]) != 7 { return 7; }
    // u8 elements stay below 256
    if (300 - b[k]) != 95 || (k + b[0]) != 205 { return 8; }
    // a loop whose index lives in a register
    let j = 0;
    let t = 0;
    while j < N fuel N {
        t = wadd(t * 1, 0) + a[j];
        j = j + 1;
    }
    if t != 92 { return 9; }
    // an inlined body: its parameter indexes
    if at(k) != 116 || at(0) != 101 { return 10; }
    return (s + a[k]) + 26;
}
@legacy;
