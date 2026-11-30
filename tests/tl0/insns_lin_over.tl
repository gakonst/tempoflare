// expect: error error 136
// A linear budget under the bound (10 per word, 9 stated) is 136.
var buf: [u64; 64];

@pre(n <= 64)
@insns(40 + 9 * n)
fn copy(n: u64) -> u64 {
    let i = 0;
    let s = 0;
    while i < n fuel 64 {
        s = wadd(s, buf[i]);
        i = i + 1;
    }
    return s;
}

fn main() -> u64 {
    return copy(3);
}
