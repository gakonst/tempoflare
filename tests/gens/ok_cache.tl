// A @cache of the generation holds its entries across calls; the ender
// empties it (the compiler clears it as t_reset returns), so an entry kept
// there is never read in a later generation.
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

@cache(Tg) var kept: [TEnt; 4];
@cache(Tg) var kept1: TEnt;

fn main() -> u64 {
    t_put(7);
    t_put(9);
    kept[1] = t_find(9);
    kept1 = t_find(7);
    if kept[1] != 2 || kept1 != 1 {
        return 1;
    }
    t_reset();
    if kept[1] != 0 || kept1 != 0 {
        return 2;
    }
    return 0;
}
