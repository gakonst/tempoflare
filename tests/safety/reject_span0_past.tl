// A guarded @span0 of 16 read at p + 16, one past its bytes.
// Expected: tl0c: error 65 line 9
var buf: [u8; 16];

@total @span0(p, 16) fn past(p: u64) -> u64 {
    if p == 0 {
        return 0;
    }
    return load8(p + 16);
}

fn main() -> u64 { return past(buf) & 1; }
