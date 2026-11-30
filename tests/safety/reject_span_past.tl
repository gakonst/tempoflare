// A span access one past its end: the loop runs i up to n inclusive, so
// load8(p + i) reads p + n, outside @span(p, n).
// Expected: tl0c: error 65 line 10 (the load8)
const SPAN_MAX = 140737488355328;
var buf: [u8; 8];

@total @span(p, n) fn sum(p: u64, n: u64) -> u64 {
    let s = 0;
    let i = 0;
    while i <= n fuel SPAN_MAX { s = s ^ load8(p + i); i = i + 1; }
    return s;
}

fn main() -> u64 { return sum(buf, 8) & 1; }
