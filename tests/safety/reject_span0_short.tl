// A caller passing an 8-byte array for a @span0 of 16: the guarded read at
// p + 15 is past it.
// Expected: tl0c: error 65 line 13
var buf: [u8; 8];

@total @span0(p, 16) fn last(p: u64) -> u64 {
    if p == 0 {
        return 0;
    }
    return load8(p + 15);
}

fn main() -> u64 { return last(buf) & 1; }
