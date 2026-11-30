// expect: exit 92
// Indexes the compiler proves in range compute the same values.
const N = 8;
var a: [u64; N];
var b: [u8; 256];
var c: [u64; 256];
var g: [[u64; 4]; 4];
struct P { x: u64, y: u64, z: u64 }
var p: [P; 4];
fn guard(x: u64) -> u64 { if x >= N { return 0; } return a[x]; }
fn main() -> u64 {
    let i = 0;
    while i < N fuel 20 { a[i] = i * 3; i = i + 1; }
    let s = a[N - 1] + a[0];
    let k = 0;
    while k < 256 fuel 300 { b[k] = k; c[k] = k + 1; k = k + 1; }
    let t = 0;
    let j = 0;
    while j < 1000 fuel 1100 { t = t + c[b[j & 255]] + a[j % N] + a[(j >> 7) & 7]; j = j + 1; }
    let q = 0;
    while q < 4 fuel 5 { let r = 0; while r < 4 fuel 5 { g[q][r] = q * 4 + r; p[r].y = r; r = r + 1; } q = q + 1; }
    let x = 5;
    if x < N && a[x] == 15 { s = s + g[3][3] + p[3].y; }
    s = s + guard(7) + guard(9);
    return (s + t) % 256;
}
@legacy;
