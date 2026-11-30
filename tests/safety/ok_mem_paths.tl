// tl0c/mem.tl's exclusive paths (tlc mem0, default on): what one call
// allocates along its paths, not their sum. An if with an else counts its
// larger arm (either); a fallback chain, a guarded attempt that keeps its
// mapping in p or failed and then "if p == 0 { ... }", its larger arm
// (fall); and a fixed-address attempt unmapped whole before its fallback
// (at, store/state.tl st_mapat's shape) one mapping. Each @mem_budget is
// one mapping of 1 MiB and its page: the sum of the paths is over it
// (reject_mem_paths keeps a leaking attempt and a short unmapping out).
@mem_budget(1052671) fn either(c: u64) -> u64 {
    let p = 0;
    if c == 1 {
        p = mmap(1048576);
    } else {
        p = mmap(524288);
    }
    return p;
}
@trusted("mmap(2) at a hint, else the mmap builtin (it halts when it fails)") @mem_budget(1052671) fn fall(a: u64) -> u64 {
    let p = 0;
    if a != 0 {
        let q = syscall6(9, a, 1048576, 3, 34, wsub(0, 1), 0);
        if q < 18446744073709547520 {
            p = q;
        }
    }
    if p == 0 {
        p = mmap(1048576);
    }
    return p;
}
@trusted("mmap(2) at a with MAP_FIXED_NOREPLACE; one placed elsewhere is unmapped, then the mmap builtin") @mem_budget(1052671) fn at(a: u64) -> u64 {
    let p = syscall6(9, a, 1048576, 3, 1065506, wsub(0, 1), 0);
    if p == a {
        return p;
    }
    if slt(p, 0) == 0 {
        syscall6(11, p, 1048576, 0, 0, 0, 0);
    }
    return mmap(1048576);
}
fn main() -> u64 {
    let a = either(1);
    let b = fall(0);
    let c = at(1099511627776);
    store8(a, 1);
    store8(b, 1);
    store8(c, 1);
    return 0;
}
@legacy;
