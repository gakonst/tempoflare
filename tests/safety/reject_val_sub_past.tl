// sb_parse (drivers/sx_validator.tl) hashes the header [hs, he) inside the
// block (b, n). A sub-span whose end the parser did not bound by n (an
// RLP length past the block) is rejected at the call that takes it.
// Expected: tl0c: error 65 line 18 (the call hash(b + 8, hl))
var blk: [u8; 128];

@span(p, n) fn hash(p: u64, n: u64) -> u64 {
    if n == 0 {
        return 0;
    }
    return load8(p);
}

@span(b, n) fn parse(b: u64, n: u64, hl: u64) -> u64 {
    if n < 8 {
        return 0;
    }
    return hash(b + 8, hl);
}

fn main() -> u64 {
    return parse(blk, 128, 200);
}
