// expect: error error 137
// A counter that steps with wadd may wrap past 2^64 and start again: it is
// no step for the trip bound (only x = x + K, which traps on overflow, is),
// so the loop has only its fuel and its @insns budget is 137.
var buf: [u64; 64];

@insns(40 + 2 * n)
@trusted("steps by 8 with wadd below n: traps past its fuel")
fn wrap(n: u64) -> u64 {
    let s = 0;
    let i = 0;
    while i < n fuel 1048576 {
        s = wadd(s, buf[(i / 8) & 63]);
        i = wadd(i, 8);
    }
    return s;
}

fn main() -> u64 {
    return wrap(128) & 1;
}
