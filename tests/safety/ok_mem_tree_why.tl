// tl0c/mem.tl's process tree: what leaves it without a bound, each named
// by a "mem tree why" line. A child block that can fall out of itself
// (ward: work() returns, and the child runs its parent's code after the
// block, forks included: "leaves"), a fork with no child block (spawn's
// fork hands its child to its caller, whose call is a plain statement:
// "fork"), and a fork in a loop with no bound on its trips (respawn's
// count: "count"). Each process alone stays bounded.
var tab: [u8; 65536];
@trusted("raw syscall: fork") fn nd_fork() -> u64 {
    return syscall6(57, 0, 0, 0, 0, 0, 0);
}
fn work(k: u64) -> u64 {
    let b = mmap(4096);
    store8(b, k & 255);
    return 0;
}
fn ward() -> u64 {
    let pid = nd_fork();
    if pid == 0 {
        work(1);
    }
    return pid;
}
fn spawn() -> u64 {
    let pid = syscall6(57, 0, 0, 0, 0, 0, 0);
    return pid;
}
fn respawn(n: u64) -> u64 {
    let i = 0;
    while i < n fuel 18446744073709551615 {
        let pid = nd_fork();
        if pid == 0 {
            work(i);
            exit(0);
        }
        i = i + 1;
    }
    return 0;
}
fn main() -> u64 {
    ward();
    spawn();
    respawn(load64(bufaddr(tab)));
    return 0;
}
@legacy;
