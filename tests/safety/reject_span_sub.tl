// A sub-span call whose offset and length name different locals: p + i
// with n - j leaves n - j bytes from p + i, past p's span when i > j.
// Expected: tl0c: error 65 line 16 (the call sum8(p + i, n - j))
const SPAN_MAX = 140737488355328;

@total @span(p, n) fn sum8(p: u64, n: u64) -> u64 {
    let s = 0;
    let i = 0;
    while i < n fuel SPAN_MAX {
        s = s ^ load8(p + i);
        i = i + 1;
    }
    return s;
}

@total @span(p, n) fn tail(p: u64, n: u64, i: u64, j: u64) -> u64 { return sum8(p + i, n - j); }

fn main() -> u64 { return 0; }
