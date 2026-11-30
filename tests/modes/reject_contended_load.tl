// tl0c: error 194 line 20.
// A plain load through contended memory outside an @atomic accessor: 194.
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

fn main() -> u64 {
    tab = mmap(4096);
    return load64(tab + 8);
}
@legacy;
