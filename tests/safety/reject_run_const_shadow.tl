// A let that shadows a const syscall number stays in force to the end of
// its block, past an inner block (and an inner let of the same name) that
// closes before the use: syscall6(KN, ...) below is brk (12), not getpid,
// and a @run function may not allocate (61); the let itself fails with
// 117 (check0's report), after the safety checks in build0 (61 first).
var acc: u64;
const KN = 39;

@run fn tick(a: u64) -> u64 {
    acc = 0;
    if a > 3 {
        let KN = 12;
        if a > 5 {
            let KN: u64 = 13;
            acc = KN;
        }
        acc = acc ^ syscall6(KN, 0, 0, 0, 0, 0, 0);
    }
    return acc;
}

fn main() -> u64 {
    return tick(1);
}
// Raw syscalls are unproven in checked code (65); @run applies either way.
@legacy;
