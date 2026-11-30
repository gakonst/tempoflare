// Below the proven lower bound: after 'i >= 1' q = p0 + 8 * i is only
// known to be 8 bytes into p0, so q - 16 can fall below it.
// Expected: tl0c: error 65 line 11 (the -; its load64 at line 12 is a raw site)
var buf: [u8; 64];

@total @span(p0, 64) fn back2(p0: u64, i: u64) -> u64 {
    if i < 1 || i > 4 {
        return 0;
    }
    let q = p0 + 8 * i;
    let p = q - 16;
    return load64(p);
}

fn main() -> u64 {
    return back2(buf, 2) & 1;
}
