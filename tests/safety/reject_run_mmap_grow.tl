// A @run function that maps fresh memory (flags 34, MAP_PRIVATE |
// MAP_ANONYMOUS, no MAP_FIXED) and unmaps a different pointer grows the
// process on every call: the mapping is an allocation and the build fails
// with 61.
var keep: u64;

@run fn grow(i: u64) -> u64 {
    let y = keep;
    let x = syscall6(9, 0, 4096, 3, 34, 18446744073709551615, 0);
    store64(x, i);
    syscall6(11, y, 4096, 0, 0, 0, 0);
    keep = x;
    return load64(x);
}

fn main() -> u64 {
    return grow(1);
}
// Raw syscalls are unproven in checked code (65); @run applies either way.
@legacy;
