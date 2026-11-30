// A @pure_in function with a private scratch (a global only the
// generation's pure functions name) and a listed helper that writes it: no
// effect anyone else can see, so it is pure and memoised.
// Runs: exit 0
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

var sc: [u8; 16];

@span(p, 8) fn triple(p: u64) -> u64 {
    store64(p, wmul(load64(p), 3));
    return 0;
}

@pure_in(Tg, triple) @stage(k: block) fn t_find3(k: u64) -> TEnt {
    let p = bufaddr(sc);
    store64(p, k);
    triple(p);
    return t_find(load64(p) / 3);
}

fn main() -> u64 {
    t_put(5);
    t_put(9);
    if t_find3(9) != 2 || t_find3(5) != 1 || t_find3(4) != 0 {
        return 1;
    }
    return 0;
}
