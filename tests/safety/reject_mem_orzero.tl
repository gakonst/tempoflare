// tl0c/mem.tl: the or-zero first-use rule needs the mapping to be the
// block's only statement. Here the block also maps a scratch page that
// stays mapped when the ring's mapping fails (ring left 0), so every call
// can map again: a million calls are past @mem_budget(16 MiB).
// Expected (check0 and tlc mem0): violation 212 line 10 (the mmap in rawmap)
const PG = 1048576;
var ring: u64;
var scratch: u64;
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
        scratch = shm(PG);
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
