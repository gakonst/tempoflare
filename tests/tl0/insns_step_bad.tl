// expect: error error 60
// A fraction's denominator is a positive number or const: n / 0 is 60.
var buf: [u64; 64];

@insns(40 + n / 0)
@trusted("sums the words at each 8th byte below n: traps past its fuel")
fn w8(n: u64) -> u64 {
    let s = 0;
    let i = 0;
    while i < n fuel 1048576 {
        s = wadd(s, buf[(i / 8) & 63]);
        i = i + 8;
    }
    return s;
}

fn main() -> u64 {
    return w8(64) & 1;
}
