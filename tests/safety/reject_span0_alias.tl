// A copy taken before the guard: q was copied while p could be 0, so
// the guard on p proves nothing about q's bytes.
// Expected: tl0c: error 65 line 11
var buf: [u8; 16];

@total @span0(p, 16) fn copy(p: u64) -> u64 {
    let q = p;
    if p == 0 {
        return 0;
    }
    return load8(q);
}

fn main() -> u64 { return copy(buf) & 1; }
