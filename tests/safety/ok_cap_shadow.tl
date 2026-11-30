// A local named like a @capacity counter is its own variable: storing it
// past N is no capacity error (73), and the counter's [0, N] is not its
// range. The fix of reject_cap_shadow.tl checks the parameter.
// Runs: exit 13
const N = 4;
var buf: [u64; N];
@capacity(N, drop) var pos: u64;

fn push(v: u64) -> u64 {
    if pos == N {
        return 1;
    }
    buf[pos] = v;
    pos = pos + 1;
    return 0;
}

fn spread(a: u64) -> u64 {
    if a > 100 {
        return 0;
    }
    let pos = a;
    pos = pos + 7;
    return pos;
}

fn get(pos: u64) -> u64 {
    if pos >= N {
        return 0;
    }
    return buf[pos];
}

fn main() -> u64 {
    push(3);
    push(5);
    return spread(1) + get(1) + get(9);
}
