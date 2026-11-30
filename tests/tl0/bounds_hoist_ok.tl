// expect: exit 54
// Straight-line accesses checked once compute the same values.
var a: [u64; 16];
var b: [u64; 12];
fn f(o: u64) -> u64 {
    a[o + 0] = wadd(b[o + 1], 1);
    a[o + 3] = wsub(b[o + 2], 1);
    let s = a[o] + a[o + 3] + (b[o + 4] & 255);
    a[o + 7] = s;
    return a[o + 7] + b[o * 2 + 1];
}
fn main() -> u64 { let i = 0; while i < 12 fuel 13 { b[i] = i; i = i + 1; } return f(2) + f(4) + f(0); }
@legacy;
