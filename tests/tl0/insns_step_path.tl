// expect: error error 137
// A counter stepped on only some paths of the body is no step: the loop has
// only its fuel (no trip bound in n, symbolic or numeric), so its @insns
// budget is 137.
var buf: [u64; 64];

@insns(40 + 2 * n)
@trusted("steps by 8 or 64 below n: traps past its fuel")
fn two(n: u64, c: u64) -> u64 {
    let s = 0;
    let i = 0;
    while i < n fuel 1048576 {
        s = wadd(s, buf[(i / 8) & 63]);
        if c != 0 {
            i = i + 64;
        } else {
            i = i + 8;
        }
    }
    return s;
}

fn main() -> u64 {
    return two(128, 1) & 1;
}
