// tl0c/mem.tl: @mem_budget(N) on a function: one call allocates at most N
// bytes (arena and mappings), proven. fill maps a 1 MiB table per call: over
// a budget of 0, error 212 at the mapping's line.
// Expected (check0 and tlc mem0; build0 builds it): violation 212 line 10
const TBN = 1048576;
var tb: u64;
var n: u64;
@mem_budget(0) fn fill() -> u64 {
    n = n + 1;
    tb = mmap(TBN);
    return 0;
}
fn main() -> u64 {
    fill();
    return 0;
}
@legacy;
