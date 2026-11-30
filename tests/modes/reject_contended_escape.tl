// tl0c: error 195 line 25.
// A contended address passed to a helper whose parameter is not declared
// contended (it would load through it plainly): 195.
@mode(contended) var tab: u64;

@mode(return: contended) @atomic fn tab_base() -> u64 {
    return tab;
}

@atomic fn tab_ld(i: u64) -> u64 {
    return load64(tab_base() + 8 * i);
}

@atomic fn tab_st(i: u64, v: u64) -> u64 {
    store64(tab_base() + 8 * i, v);
    return 0;
}

fn peek(p: u64) -> u64 {
    return load64(p);
}

fn main() -> u64 {
    tab = mmap(4096);
    return peek(tab_base());
}
@legacy;
