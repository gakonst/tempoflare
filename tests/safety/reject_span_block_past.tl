// A block decoder with @span(p, n) (blocktest.tl's bt_decode, bt_import):
// a block length past the buffer it lies in, as a mutant longer than its
// buffer or an accepted block read with another block's length, is rejected.
// Expected: tl0c: error 65 line 16 (the call decode(blk, 48))
var blk: [u8; 32];

@span(p, n) fn decode(p: u64, n: u64) -> u64 {
    if n < 1 {
        return 0;
    }
    return load8(p);
}

fn main() -> u64 {
    let a = decode(blk, 32);
    return a + decode(blk, 48);
}
