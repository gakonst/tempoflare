// Runs: exit 0
// Contention: memory shared across processes is read and written through
// its declared @atomic accessors; a contended address flows only into a
// contended global, parameter or result. A shared global is read plainly.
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

@mode(shared) var ro: u64;
@mode(contended) var arr: [u64; 8];

@atomic fn arr_inc(i: u64) -> u64 {
    if i < 8 {
        arr[i] = arr[i] + 1;
    }
    return 0;
}

fn main() -> u64 {
    tab = mmap(4096);
    ro = mmap(4096);
    tab_st(3, 7);
    arr_inc(2);
    if tab_ld(3) != 7 || load64(ro) != 0 {
        return 1;
    }
    return 0;
}
@legacy;
