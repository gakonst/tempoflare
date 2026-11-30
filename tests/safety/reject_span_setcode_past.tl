// An account's code pointer stored with its length: sx_set_code's shape
// (exec/state.tl), which @span(a, n) makes the caller prove. Code read later
// trusts the pair, so a caller holding 16 bytes that stores length 64 would
// let execution read 48 bytes past them.
// Expected: tl0c: error 65 line 18 (the call set_code(1, code, 64))
var code: [u8; 16];
var cptr: [u64; 4];
var clen: [u64; 4];

@span(a, n) @pre(i < 4) fn set_code(i: u64, a: u64, n: u64) -> u64 {
    cptr[i] = a;
    clen[i] = n;
    return 0;
}

fn main() -> u64 {
    set_code(0, code, 16);
    return set_code(1, code, 64);
}
