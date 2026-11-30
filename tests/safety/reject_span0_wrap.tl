// A guarded @span0 read below its base (p - 1) and at an unbounded offset
// (p + i can wrap): neither lies in its 16 bytes.
// Expected: tl0c: error 65 line 10
var buf: [u8; 16];

@total @span0(p, 16) fn below(p: u64, i: u64) -> u64 {
    if p == 0 {
        return 0;
    }
    let a = load8(p - 1);
    return a ^ load8(p + i);
}

fn main() -> u64 { return below(buf, 0) & 1; }
