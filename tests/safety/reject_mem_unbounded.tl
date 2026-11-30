// tl0c/mem.tl: a mapping whose count has no bound (a loop with no
// proven trip bound but a fuel past 2^62) under a process budget: error
// 213 at the site that leaves the bound without one.
// Expected (check0 and tlc mem0; build0 builds it): violation 213 line 13
const TBN = 1048576;
const FOREVER = 18446744073709551615;
var tb: u64;
var go: u64;
@mem_budget(1073741824) fn main() -> u64 {
    go = 1;
    let i = 0;
    while go == 1 && i < FOREVER fuel FOREVER {
        tb = mmap(TBN);
        i = i + 1;
    }
    return 0;
}
@legacy;
