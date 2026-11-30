// tl0c/mem.tl (tlc mem0): a process's memory bound, proven. The data
// segment (tab, 64 KiB), one mapping made once (tb_init, @once), a
// first-use buffer (if buf == 0), arena records per loop trip (at most 16
// of 4096 bytes each), and a mapping sized by an input (cap, @mem_input
// with @range: the bound reads it at 1,048,576) whose bytes per unit the
// form names. @mem_budget(64 MiB) holds.
// Runs: exit 0.
const PAGE = 4096;
const TBN = 1048576;
var tab: [u8; 65536];
var tb: u64;
var buf: u64;
@range(1048576) @mem_input("cap") var cap: u64;
@once fn tb_init() -> u64 {
    if tb != 0 {
        return 0;
    }
    tb = mmap(TBN);
    return 0;
}
fn use_buf() -> u64 {
    if buf == 0 {
        buf = arena_alloc(PAGE);
    }
    return buf;
}
@mem_budget(67108864) fn main() -> u64 {
    tb_init();
    cap = 4096;
    let m = mmap(cap * 8);
    let i = 0;
    while i < 16 fuel 16 {
        let r = arena_alloc(PAGE);
        store8(r, 1);
        use_buf();
        tb_init();
        i = i + 1;
    }
    store8(m, 1);
    store8(bufaddr(tab), 1);
    return 0;
}
@legacy;
