// tl0c/mem.tl's process tree (tlc mem0's "mem tree" lines): the parent's
// bound plus, per forked child, how many the tree can hold times its
// process's private pages (its block's own mapping, the stack, the arena,
// the data segment and the parent's private mappings; the MAP_SHARED ring
// is counted once, in the parent). Four workers forked in a loop of 4 and
// one helper through a fork wrapper (nd_fork: its call is the fork), each
// child block ending in exit; sys(61, ...) (wait4) through a multiplexing
// wrapper whose fork is under "if nr == 57" is no fork. The tree is
// finite: "mem tree ... causes 0".
const PG = 1048576;
var tab: [u8; 65536];
var ring: u64;
var priv: u64;
@trusted("raw mmap: anonymous, MAP_SHARED (33) or MAP_PRIVATE (34); halts when it fails") fn rawmap(n: u64, fl: u64) -> u64 {
    let m = 0;
    if fl == 33 {
        m = syscall6(9, 0, n, 3, 33, 18446744073709551615, 0);
    } else {
        m = syscall6(9, 0, n, 3, 34, 18446744073709551615, 0);
    }
    if m > 18446744073709547520 {
        exit(97);
    }
    return m;
}
@trusted("raw syscall: fork") fn nd_fork() -> u64 {
    return syscall6(57, 0, 0, 0, 0, 0, 0);
}
@trusted("fork (57) or wait4 (61) on pid a") fn sys(nr: u64, a: u64) -> u64 {
    if nr == 57 {
        return syscall6(57, 0, 0, 0, 0, 0, 0);
    }
    return syscall6(61, a, 0, 0, 0, 0, 0);
}
fn work(k: u64) -> u64 {
    let b = mmap(4096);
    store8(b, k & 255);
    tab[k & 65535] = 1;
    return 0;
}
fn main() -> u64 {
    ring = rawmap(PG, 33);
    priv = rawmap(2 * PG, 34);
    let i = 0;
    while i < 4 fuel 4 {
        let pid = sys(57, 0);
        if pid == 0 {
            work(i);
            exit(0);
        }
        sys(61, pid);
        i = i + 1;
    }
    let h = nd_fork();
    if h == 0 {
        work(9);
        exit(0);
    }
    sys(61, h);
    store8(ring, 1);
    store8(priv, 1);
    return 0;
}
@legacy;
