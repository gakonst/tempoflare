// A word store through a forged pointer: w_st (exec/word.tl) now carries
// @span(d, 32), so a store to a global's integer value (an address no
// allocation or span getter proved) is rejected.
// Expected: tl0c: error 65 line 16 (the store w_st(p, 0, 1))
var p: u64;               // an address held as a plain integer
var cell: [u8; 32];

@span(d, 32) @pre(i < 4) fn w_st(d: u64, i: u64, v: u64) -> u64 {
    store64(d + 8 * i, v);
    return 0;
}

fn main() -> u64 {
    w_st(cell, 3, 1);
    p = 4096;
    w_st(p, 0, 1);
    return 0;
}
