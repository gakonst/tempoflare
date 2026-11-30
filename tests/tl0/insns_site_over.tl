// expect: error error 136
// An inlined wrapper at a constant site under its bound: s10's call of w8
// through z8 costs w8 at 10 (tl0c/cost.tl ic_arg_res), over the stated 52.
var buf: [u64; 64];

@pre(n <= 1048576) fn z8(n: u64) -> u64 {
    return w8(n);
}

fn main() -> u64 {
    return s10() & 1;
}

@insns(52)
fn s10() -> u64 {
    return z8(10);
}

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
