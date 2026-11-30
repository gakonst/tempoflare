// A span parameter the body moves: the fact would go stale, so it is
// malformed.
// Expected: tl0c: error 60 line 6
var buf: [u8; 16];

@span(p, n) fn skip(p: u64, n: u64) -> u64 {
    p = p + 1;
    return n;
}

fn main() -> u64 { return skip(buf, 16) & 1; }
