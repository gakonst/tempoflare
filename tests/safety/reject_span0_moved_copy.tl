// A local moved off the guarded @span0 base: q = q + 16 leaves its bytes,
// and an assigned local has no form.
// Expected: tl0c: error 65 line 11
var buf: [u8; 16];

@total @span0(p, 16) fn moved(p: u64) -> u64 {
    if p == 0 {
        return 0;
    }
    let q = p;
    q = q + 16;
    return load8(q);
}

fn main() -> u64 { return moved(buf) & 1; }
