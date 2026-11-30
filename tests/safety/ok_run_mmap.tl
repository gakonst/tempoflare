// A @run function may map memory without growing the process: a
// MAP_FIXED mapping over a range the @init entry reserved (flags 0x32),
// and a transient mapping it unmaps again in the same function
// (syscall6(11, x, ...)). Neither is an allocation for @run's rule (61).
// Runs: exit 7.
var base: u64;

@init fn setup() -> u64 {
    base = syscall6(9, 0, 8192, 3, 34, 18446744073709551615, 0);
    return 0;
}

@run fn remap(i: u64) -> u64 {
    let p = syscall6(9, base, 4096, 3, 50, 18446744073709551615, 0);
    store64(p, i);
    return load64(p);
}

@run fn scratch(i: u64) -> u64 {
    let x = syscall6(9, 0, 4096, 3, 34, 18446744073709551615, 0);
    store64(x, i);
    let v = load64(x);
    syscall6(11, x, 4096, 0, 0, 0, 0);
    return v;
}

fn main() -> u64 {
    setup();
    let r = 0;
    let i = 0;
    while i < 8 fuel 8 {
        r = remap(i) + scratch(i) - i;
        i = i + 1;
    }
    return r;
}
// Raw syscalls are unproven in checked code (65); @run applies either way.
@legacy;
