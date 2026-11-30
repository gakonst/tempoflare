// tl0c: error 157 line 35.
// Every parameter is block stage or earlier, so the function would be
// memoised, but the memo keeps at most three arguments: 157.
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

@pure_in(Tg) @stage(a: chain, b: chain, c: block, d: block) fn t_find4(a: u64, b: u64, c: u64, d: u64) -> TEnt {
    return t_find(a + b + c + d);
}

fn main() -> u64 {
    t_put(9);
    return t_find4(1, 2, 3, 3);
}
