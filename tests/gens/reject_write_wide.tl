// tl0c: error 151 line 63.
// A wide store through a pointer derived from protected data (a helper
// that zeroes 16 bytes at its parameter with vzero, passed an address of
// the table): 151 at the call, as for store64 (reject_write_ptr).
gen Tg ends by t_reset grows by t_put protects t_key, t_n;
unit TEnt@Tg;
var t_key: [u64; 16];
@capacity(16, fatal) var t_n: u64;

fn t_reset() -> u64 {
    t_n = 0;
    return 0;
}

fn t_put(k: u64) -> u64 {
    let n = t_n;
    if n >= 16 {
        exit(9);
    }
    t_key[n] = k;
    t_n = n + 1;
    return n;
}

@pure_in(Tg) @stage(k: chain) fn t_find(k: u64) -> TEnt {
    let i = 0;
    while i < t_n && i < 16 fuel 16 {
        if t_key[i] == k {
            return i + 1;
        }
        i = i + 1;
    }
    return 0;
}

gen Tp ends by tp_reset grows by tp_init protects t_tabp;
@range(140737488355328) var t_tabp: u64;
@trusted("arena_alloc maps n bytes or halts") @span(return, n) fn t_alloc(n: u64) -> u64 {
    return arena_alloc(n);
}

fn tp_init() -> u64 {
    t_tabp = t_alloc(64);
    return 0;
}

fn tp_reset() -> u64 {
    if t_tabp != 0 {
        store64(t_tabp, 0);
    }
    return 0;
}

@span(p, 16) fn zero16(p: u64) -> u64 {
    vzero(p, 16);
    return 0;
}

fn main() -> u64 {
    tp_init();
    t_put(9);
    if t_tabp != 0 {
        zero16(t_tabp + 8);
    }
    return t_find(9);
}
