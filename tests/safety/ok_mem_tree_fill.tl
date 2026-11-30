// tl0c/mem.tl's process tree with a claimed global array (@mem_fill on
// BSS, as store/r3.tl r3_pw): the parent counts it at its resident form
// (units, at most 2^20 of 128 bytes), not its 1 GiB, and each of the two
// forked children counts its copy the same way, a private term ("mem tree
// cow form maps ... + 128 * units"): a child runs the same bump from the
// counter's value at the fork, so it writes no page past it. "mem tree
// cow data" is the data segment without the array.
// Runs: exit 0.
@range(1048576) @mem_input("units") var top: u64;
@mem_fill(top, 128, 0, "every index used with pool is below 16 * top: new hands out ids below the bump") var pool: [u64; 134217728];
@trusted("fork (57) or wait4 (61) on pid a") fn sys(nr: u64, a: u64) -> u64 {
    if nr == 57 {
        return syscall6(57, 0, 0, 0, 0, 0, 0);
    }
    return syscall6(61, a, 0, 0, 0, 0, 0);
}
fn new() -> u64 {
    if top >= 1048575 {
        exit(9);
    }
    let id = top;
    top = top + 1;
    pool[id * 16] = id;
    return id;
}
fn main() -> u64 {
    let i = 0;
    while i < 2 fuel 2 {
        let pid = sys(57, 0);
        if pid == 0 {
            new();
            exit(0);
        }
        sys(61, pid);
        i = i + 1;
    }
    new();
    return 0;
}
@legacy;
