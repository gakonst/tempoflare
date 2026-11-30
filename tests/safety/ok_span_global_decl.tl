// Declared span globals (tl0c/region.tl rg_gspans, rg_gstore): "@span(K)
// var g: u64;" says g is 0 or the base of K mapped bytes. Every store of g,
// in every function, proves its value has K bytes (an allocation, a global
// array's bytes, a local or parameter span of at least K) or is 0; where
// the prover knows g nonzero, g's value has K bytes.
// Runs: exit 0.
const K = 64;
@span(K) var g_buf: u64;
@span(32) var g_key: u64;
var g_arr: [u8; 64];

@span(return, n) fn t_alloc(n: u64) -> u64 {
    return arena_alloc(n);
}

@halts("the test stops when its global is unset") fn die(c: u64) -> ! {
    exit(c);
    return 0;
}

fn init() -> u64 {
    let b = t_alloc(2 * K);
    g_buf = b;
    return 0;
}

@span(k, 32) fn set_key(k: u64) -> u64 {
    g_key = k;
    return 0;
}

fn use_arr() -> u64 {
    g_buf = bufaddr(g_arr);
    return 0;
}

fn clear() -> u64 {
    g_buf = 0;
    return 0;
}

@span(return, K) fn buf() -> u64 {
    if g_buf == 0 { die(99); return 0; }
    return g_buf;
}

fn main() -> u64 {
    init();
    set_key(t_alloc(32));
    store64(buf() + K - 8, 3);
    if g_key == 0 { return 1; }
    store8(g_key + 31, 4);
    let v = load64(buf() + K - 8) ^ load8(g_key + 31);
    use_arr();
    clear();
    return (v ^ 7) & 0;
}
