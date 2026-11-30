// A raw load past its region: get_last loads p + 24, so it requires 32
// bytes at p (tl0c/region.tl), and the caller passes a 16-byte array.
// Expected: tl0c: error 65 line 11 (the call get_last(small))
var small: [u8; 16];

fn get_last(p: u64) -> u64 {
    let q = p + 24;
    return load64(q);
}

fn main() -> u64 { return get_last(small) & 1; }
