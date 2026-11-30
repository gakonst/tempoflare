// expect: exit 42
// tl0c emits every load and store it is given (docs/ARCHITECTURE.md, tl0:
// "Every load and store"). Two processes share one page (mmap MAP_SHARED,
// then fork): each spins on a word only the other writes, so a load hoisted
// out of either loop would spin until its fuel traps. The parent counts
// up through the word it owns (a store per step, each awaited by the child,
// so no store can be merged with the next) and the child echoes each step
// into its own word.
const N = 1000;
const SPIN = 4000000000;
fn wait_for(p: u64, v: u64) -> u64 {
    let n = 0;
    while load64(p) != v fuel SPIN {
        n = n + 1;
    }
    return n;
}
fn main() -> u64 {
    // MAP_SHARED 1 | MAP_ANONYMOUS 0x20
    let m = syscall6(9, 0, 4096, 3, 33, 18446744073709551615, 0);
    if m >= 0xfffffffffffff000 { return 1; }
    let a = m;          // the parent's word
    let b = m + 64;     // the child's word, on its own line
    let pid = syscall6(57, 0, 0, 0, 0, 0, 0);
    if pid == 0 {
        let i = 1;
        let s = 0;
        while i <= N fuel N {
            s = s + wait_for(a, i);
            store64(b, i);
            i = i + 1;
        }
        exit(0);
    }
    let i = 1;
    let s = 0;
    while i <= N fuel N {
        store64(a, i);
        s = s + wait_for(b, i);
        i = i + 1;
    }
    let st = arena_alloc(8);
    syscall6(61, pid, st, 0, 0, 0, 0);
    if load64(st) != 0 { return 2; }
    if load64(b) != N { return 3; }
    return 42;
}
@legacy;
