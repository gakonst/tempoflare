// A word read past a span's scale: under @span(p, n * 4) word i < n is at
// 8i, up to 8n - 8, past the 4n bytes, so the load stays unproven.
// Expected: tl0c: error 65 line 9 (the load64)
var buf: [u8; 64];
var g: u64;

@span(p, n * 4) fn rd(p: u64, n: u64, i: u64) -> u64 {
    if i >= n { return 0; }
    return load64(p + i * 8);
}

fn main() -> u64 { return rd(buf, 16, g) & 1; }
