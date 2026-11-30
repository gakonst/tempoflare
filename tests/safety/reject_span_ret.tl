// A return span the body does not keep: take says its result has n bytes
// but returns its 8-byte argument, so a caller's fill(p, n) would write past
// it. Expected: tl0c: error 65 line 7 (the return)
var small: [u8; 8];

@total @span(p, 8, return, n) fn take(p: u64, n: u64) -> u64 {
    return p;
}

fn main() -> u64 { return take(small, 16) & 1; }
