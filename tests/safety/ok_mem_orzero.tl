// tl0c/mem.tl: a first-use block whose only statement stores a mapping
// that is 0 when it fails ("if g == 0 { g = shm(N); }", shm a wrapper
// that maps one region and returns it, or 0 when mmap fails) runs while g
// is 0 and maps nothing when it leaves g 0, so it maps once in the
// process (node/state_disk3.tl's d3h_init, drivers/node_follow.tl's
// ys_eb). A million calls stay under @mem_budget(16 MiB). Runs: exit 0.
const PG = 1048576;
var ring: u64;
@trusted("mmap(2) of n shared bytes; 0 when it fails") fn rawmap(n: u64) -> u64 {
    let m = syscall6(9, 0, n, 3, 33, 18446744073709551615, 0);
    if m > 18446744073709547520 {
        return 0;
    }
    return m;
}
fn shm(n: u64) -> u64 {
    return rawmap(n);
}
fn ring_get() -> u64 {
    if ring == 0 {
        ring = shm(4 * PG);
    }
    return ring;
}
@mem_budget(16777216) fn main() -> u64 {
    let k = 0;
    while k < 1000000 fuel 1000000 {
        ring_get();
        k = k + 1;
    }
    return 0;
}
@legacy;
