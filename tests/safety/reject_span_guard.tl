// A constant offset past a guard that is too weak: n >= 8 does not cover a
// word at p + 4 (bytes 4..11).
// Expected: tl0c: error 65 line 10 (the load64)
var buf: [u8; 16];

@total @span(p, n) fn word4(p: u64, n: u64) -> u64 {
    if n < 8 {
        return 0;
    }
    return load64(p + 4);
}

fn main() -> u64 { return word4(buf, 16) & 1; }
