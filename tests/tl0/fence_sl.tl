// expect: exit 42
// fence_sl() (docs/ARCHITECTURE.md, tl0) orders every earlier store before
// every later load on ordinary memory: lock or [rsp], 0. Two processes run
// the store-buffering litmus over a shared page, a fresh pair of words per
// round: the parent stores x[k] = 1, fences, then reads y[k]; the child
// stores y[k] = 1, fences, then reads x[k]. x86-TSO lets a load pass an
// earlier store, so without the fence both may read 0; with it, at least one
// sees the other's 1 in every round. fence_sl returns 0 and stands as a
// statement.
const N = 2000;
const SPIN = 4000000000;
fn wait_ge(p: u64, v: u64) -> u64 {
    let n = 0;
    while load64(p) < v fuel SPIN {
        n = n + 1;
    }
    return n;
}
fn main() -> u64 {
    if fence_sl() != 0 { return 1; }
    // 4 pages, MAP_SHARED 1 | MAP_ANONYMOUS 0x20
    let m = syscall6(9, 0, 65536, 3, 33, 18446744073709551615, 0);
    if m >= 0xfffffffffffff000 { return 2; }
    let go = m;              // the parent's round
    let done = m + 64;       // the child's last round
    let x = m + 128;         // the parent's words
    let y = m + 16512;       // the child's words
    let r = m + 32896;       // what the child read
    let pid = syscall6(57, 0, 0, 0, 0, 0, 0);
    if pid == 0 {
        let k = 1;
        let s = 0;
        while k <= N fuel N {
            s = wadd(s, wait_ge(go, k));
            store64(y + 8 * k, 1);
            fence_sl();
            store64(r + 8 * k, load64(x + 8 * k));
            store64(done, k);
            k = k + 1;
        }
        exit(s & 0);
    }
    let both = 0;
    let k = 1;
    while k <= N fuel N {
        store64(go, k);
        store64(x + 8 * k, 1);
        fence_sl();
        let r1 = load64(y + 8 * k);
        let w = wait_ge(done, k);
        if w == 18446744073709551615 { return 5; }
        if r1 == 0 && load64(r + 8 * k) == 0 {
            both = both + 1;
        }
        k = k + 1;
    }
    let st = arena_alloc(8);
    syscall6(61, pid, st, 0, 0, 0, 0);
    if load64(st) != 0 { return 3; }
    if both != 0 { return 4; }
    return 42;
}
@legacy;
