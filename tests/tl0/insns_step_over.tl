// expect: error error 136
// A fractional budget under the bound: w64's body (29 instructions) runs
// at most n / 64 times, over the stated 28 * n / 64, so build0 stops with
// 136 (fractions compare exactly, coefficient by coefficient).
var buf: [u64; 64];

@insns(30 + 28 * n / 64)
@trusted("sums two words per 64 bytes below n: traps past its fuel")
fn w64(n: u64) -> u64 {
    let s = 0;
    let i = 0;
    while i < n && i + 64 <= n fuel 1048576 {
        s = wadd(s, buf[(i / 64) & 63]);
        s = wadd(s, buf[(i / 64 + 1) & 63]);
        i = i + 64;
    }
    return s;
}

fn main() -> u64 {
    return w64(128) & 1;
}
