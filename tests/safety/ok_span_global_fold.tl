// Span globals (tl0c/region.tl rg_gspans) whose allocation size is a
// constant expression (literals and constants joined by * and +, one level
// of parentheses), read through getters that halt on 0 with a dead
// "return 0" after the halt: a return after a statement that leaves is never
// reached, so it needs no span (rg_return). The allocators themselves are
// checked: arena_alloc and mmap are intrinsics whose contract is the bytes
// asked for or a halt.
// Runs: exit 0.
const N = 64;
const M = 3;
var g_tab: u64;
var g_hdr: u64;

@span(return, n) fn t_alloc(n: u64) -> u64 {
    return arena_alloc(n);
}

@span(return, n) fn t_map(n: u64) -> u64 {
    return mmap(n);
}

@halts("the test stops when its global is unset") fn die(c: u64) -> ! {
    exit(c);
    return 0;
}

fn init() -> u64 {
    g_tab = t_alloc(8 * N);
    g_hdr = t_map(16 * (N + M) + 8);
    return 0;
}

@span(return, 8 * N) fn tab() -> u64 {
    if g_tab == 0 { die(99); return 0; }
    return g_tab;
}

@span(return, 1080) fn hdr() -> u64 {
    if g_hdr == 0 { die(99); return 0; }
    return g_hdr;
}

fn main() -> u64 {
    init();
    store64(tab() + 8 * (N - 1), 5);
    store64(hdr() + 1072, 2);
    return (load64(tab() + 8 * (N - 1)) ^ load64(hdr() + 1072)) & 0;
}
