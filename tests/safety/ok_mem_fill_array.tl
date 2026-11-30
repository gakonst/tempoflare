// tl0c/mem.tl @mem_fill on a global array (BSS): the data segment counts
// it whole (1 GiB here), the resident bound at its input's capacity
// instead (units, at most 2^20 of 128 bytes: 128 MiB and a page), so
// main's @mem_budget(256 MiB) holds; "mem resident ... data D" is the data
// segment without it (store/r3.tl r3_pw, claimed by r3_top).
// Runs: exit 0.
@range(1048576) @mem_input("units") var top: u64;
@mem_fill(top, 128, 0, "every index used with pool is below 16 * top: new hands out ids below the bump") var pool: [u64; 134217728];
fn new() -> u64 {
    if top >= 1048575 {
        exit(9);
    }
    let id = top;
    top = top + 1;
    pool[id * 16] = id;
    return id;
}
@mem_budget(268435456) fn main() -> u64 {
    let i = 0;
    while i < 1000 fuel 1000 {
        new();
        i = i + 1;
    }
    return 0;
}
@legacy;
