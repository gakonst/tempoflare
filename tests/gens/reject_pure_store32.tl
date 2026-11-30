// tl0c: error 152 line 36.
// A @pure_in function that writes memory it was given with store32 writes
// outside its scratch: 152 (and rdtsc there too: reject_pure_rdtsc).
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

@pure_in(Tg) @span(p, 4) fn t_mark(p: u64) -> u64 {
    store32(p, 7);
    return 0;
}

var t_dst: [u8; 8];

fn main() -> u64 {
    t_put(9);
    t_mark(bufaddr(t_dst));
    return t_find(9);
}
