// A guard on another value: q != 0 says nothing of p.
// Expected: tl0c: error 65 line 9
var buf: [u8; 16];

@total @span0(p, 16) fn other(p: u64, q: u64) -> u64 {
    if q == 0 {
        return 0;
    }
    return load8(p);
}

fn main() -> u64 { return other(buf, 1) & 1; }
