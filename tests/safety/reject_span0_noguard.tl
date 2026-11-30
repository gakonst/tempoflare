// A @span0 parameter read with no guard: p may be 0, so load8(p + 1)
// reads address 1.
// Expected: tl0c: error 65 line 6
@total @span0(p, 16) fn second(p: u64) -> u64 {
    let x = 1;
    return load8(p + x);
}

fn main() -> u64 { return second(0) & 1; }
