// A word accessor whose span says n * 8: a caller with only n bytes is
// short. buf holds 16 bytes; rd reads word i < n, so its span is 8n bytes,
// and the call says n = 16 (128 bytes): past 16, within 8 * 16.
// Expected: tl0c: error 65 line 13 (the call rd(buf, 16, 3))
var buf: [u8; 16];

@trusted("raw word load; @pre keeps i inside the span") @span(p, n * 8) @pre(i < n) fn rd(p: u64, n: u64, i: u64) -> u64 {
    return load64(p + i * 8);
}

fn ok() -> u64 { return rd(buf, 2, 1); }

fn main() -> u64 { return (rd(buf, 16, 3) ^ ok()) & 1; }
