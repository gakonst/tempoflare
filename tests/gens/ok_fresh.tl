// An entry found again after the ender (a new value since the call) is
// fresh; reassigning a kept one is the fix for reject_stale.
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

fn main() -> u64 {
    t_put(9);
    let e = t_find(9);
    if e != 1 {
        return 1;
    }
    t_reset();
    t_put(4);
    t_put(9);
    e = t_find(9);
    if e != 2 {
        return 1;
    }
    return 0;
}
