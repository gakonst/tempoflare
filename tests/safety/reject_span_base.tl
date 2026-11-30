// A raw accessor called with a base that is not a span of the length it
// claims: buf holds 8 bytes and the call says 16, so the halting check
// i < n would let rd8 read past buf. @span(base, n) rejects the call.
// Expected: tl0c: error 65 line 12 (the call rd8(buf, 16, 9))
var buf: [u8; 8];

@trusted("raw load; a halting check keeps i inside the span") @span(base, n) @pre(i < n) fn rd8(base: u64, n: u64, i: u64) -> u64 {
    if i >= n { exit(70); }
    return load8(base + i);
}

fn main() -> u64 { return rd8(buf, 16, 9); }
