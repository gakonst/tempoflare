// A getter whose halt can return: die() here does not always leave, so the
// "return 0" after it is reachable and 0 has no span.
// tl0c: error 65 line 23.
const N = 64;
var g_tab: u64;
var g_on: u64;

@span(return, n) fn t_alloc(n: u64) -> u64 {
    return arena_alloc(n);
}

fn die(c: u64) -> u64 {
    if g_on != 0 { exit(c); }
    return 0;
}

fn init() -> u64 {
    g_tab = t_alloc(8 * N);
    return 0;
}

@span(return, 8 * N) fn tab() -> u64 {
    if g_tab == 0 { die(99); return 0; }
    return g_tab;
}

fn main() -> u64 {
    init();
    return load64(tab()) & 0;
}
