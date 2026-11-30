// expect: error error 60
// Only a term with a size takes a fraction: in a linear budget the
// constant's 80 / 2 is 60 (a constant budget is a constant expression, and
// 80 / 2 there is 40).
var buf: [u64; 64];

@insns(80 / 2 + 2 * n)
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
