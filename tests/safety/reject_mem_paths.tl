// tl0c/mem.tl's exclusive paths refuse what would leak: a fallback chain
// whose attempt maps twice (leak keeps one mapping, not both, so "if p ==
// 0" can run with the other still mapped) and an unmapping shorter than
// the mapping (short) count their sums, over the one-mapping budgets: 212
// on each.
@trusted("mmap(2) at a hint and a scratch page, else the mmap builtin") @mem_budget(1052671) fn leak(a: u64) -> u64 {
    let p = 0;
    if a != 0 {
        let s = mmap(4096);
        let q = syscall6(9, a, 1048576, 3, 34, wsub(0, 1), 0);
        if q < 18446744073709547520 {
            p = q;
        }
        store8(s, 1);
    }
    if p == 0 {
        p = mmap(1048576);
    }
    return p;
}
@trusted("mmap(2) at a with MAP_FIXED_NOREPLACE; one placed elsewhere loses its first page only, then the mmap builtin") @mem_budget(1052671) fn short(a: u64) -> u64 {
    let p = syscall6(9, a, 1048576, 3, 1065506, wsub(0, 1), 0);
    if p == a {
        return p;
    }
    if slt(p, 0) == 0 {
        syscall6(11, p, 4096, 0, 0, 0, 0);
    }
    return mmap(1048576);
}
fn main() -> u64 {
    let b = leak(0);
    let c = short(1099511627776);
    store8(b, 1);
    store8(c, 1);
    return 0;
}
@legacy;
