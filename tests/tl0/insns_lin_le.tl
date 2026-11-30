// expect: exit 42
// x <= p runs at most p + 1 times: @insns(C + K * p) holds with the body
// counted p + 1 times (its constant takes one body), and a call with a
// constant argument costs the form at it.
@trusted("sums n + 1 words: the caller keeps n in its table")
@insns(40 + 9 * n)
fn upto(n: u64) -> u64 {
    let i = 0;
    let s = 0;
    while i <= n fuel 1048576 {
        s = wadd(s, i);
        i = i + 1;
    }
    return s;
}

@insns(200)
fn ten() -> u64 {
    return upto(8);
}

fn main() -> u64 {
    if ten() == 36 {
        return 42;
    }
    return 1;
}
