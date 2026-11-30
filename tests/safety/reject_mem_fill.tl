// tl0c/mem.tl: @mem_fill whose counter is not held under an input. As
// ok_mem_fill, but ent_new refuses an entry only past the mapping's own
// capacity (EMAX), not past maxn: hw is held only by the mapping's size,
// so the claim fails with 214 on that guard's line.
// main's @mem_budget then fails too (212: the resident bound is the mapped
// one). Expected (check0 and tlc mem0; build0 builds it): violation 214
// line 31, violation 212
const TABB = 67108864;
const ENT = 64;
const EMAX = 1048576;
@mem_fill(hw, ENT, 0, "entries are handed out only by ent_new: hw's increment, or the free list of entries it handed out") var tab: u64;
@range(1048576) var hw: u64;
@range(1048576) var live: u64;
var free: u64;
@range(1024) @mem_input("maxn") var maxn: u64;
@once fn tab_init() -> u64 {
    if tab != 0 {
        return 0;
    }
    tab = mmap(TABB);
    maxn = 1024;
    return 0;
}
fn ent(e: u64) -> u64 {
    if tab == 0 || e == 0 || e > EMAX {
        exit(9);
    }
    return tab + (e - 1) * ENT;
}
fn ent_new() -> u64 {
    if live >= EMAX {
        return 0;
    }
    let e = free;
    if e != 0 {
        free = load64(ent(e));
    } else {
        if hw >= EMAX {
            return 0;
        }
        hw = hw + 1;
        e = hw;
    }
    live = live + 1;
    store64(ent(e), 0);
    return e;
}
fn ent_free(e: u64) -> u64 {
    store64(ent(e), free);
    free = e;
    if live > 0 {
        live = live - 1;
    }
    return 0;
}
@mem_budget(16777216) fn main() -> u64 {
    tab_init();
    let i = 0;
    while i < 100 fuel 100 {
        let e = ent_new();
        if e != 0 && (i & 1) == 1 {
            ent_free(e);
        }
        i = i + 1;
    }
    return 0;
}
@legacy;
