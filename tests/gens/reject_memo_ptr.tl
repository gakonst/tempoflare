// tl0c: error 157 line 35.
// A memoised function keyed on a pointer: its answer depends on the bytes
// the pointer reaches, which the memo does not compare: 157.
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

@pure_in(Tg) @stage(p: block) @span(p, 8) fn t_find_at(p: u64) -> TEnt {
    return t_find(load64(p));
}

var t_buf: [u8; 8];

fn main() -> u64 {
    let p = bufaddr(t_buf);
    store64(p, 9);
    t_put(9);
    return t_find_at(p);
}
