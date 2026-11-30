// A caller passing a span shorter than its length: buf holds 8 bytes and
// the call says 16, so sum's loop would read past it.
// Expected: tl0c: error 65 line 14 (the call sum(buf, 16))
const SPAN_MAX = 140737488355328;
var buf: [u8; 8];

@span(p, n) fn sum(p: u64, n: u64) -> u64 {
    let s = 0;
    let i = 0;
    while i < n fuel SPAN_MAX { s = s ^ load8(p + i); i = i + 1; }
    return s;
}

fn main() -> u64 { return sum(buf, 16) & 1; }
