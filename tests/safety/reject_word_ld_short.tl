// A word load from a buffer shorter than a word: w_ld (exec/word.tl) was
// @trusted raw limb access on any pointer; it now carries @span(a, 32), so a
// limb load from a 16-byte buffer (a forged word pointer) is rejected.
// Expected: tl0c: error 65 line 16 (the load w_ld(half, 3))
var full: [u8; 32];
var half: [u8; 16];

@span(a, 32) @pre(i < 4) fn w_ld(a: u64, i: u64) -> u64 {
    return load64(a + 8 * i);
}

fn main() -> u64 {
    // limb 3 of a 32-byte word is proven; any limb of the 16-byte buffer
    // is not, since a word is 32 bytes whatever limb is read
    let ok = w_ld(full, 3);
    return w_ld(half, 3) + ok;
}
