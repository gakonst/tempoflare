// A mapping passed straight into a call is never unmapped, even when the
// function unmaps the pointer that happens to precede it: it grows the
// process on every @run call (61).
@run fn grow(p: u64) -> u64 {
    store64(p, syscall6(9, 0, 4096, 3, 34, 18446744073709551615, 0));
    syscall6(11, p, 4096, 0, 0, 0, 0);
    return 0;
}

fn main() -> u64 {
    let q = syscall6(9, 0, 4096, 3, 34, 18446744073709551615, 0);
    return grow(q);
}
// Raw syscalls are unproven in checked code (65); @run applies either way.
@legacy;
