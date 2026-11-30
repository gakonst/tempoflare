// tl0c: error 152 line 38.
// A @pure_in function that copies into memory it was given with vcopy
// writes outside its scratch: an effect (152), as a store64 there is.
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

var t_src: [u8; 32];

@pure_in(Tg) @span(p, 32) fn t_fill(p: u64) -> u64 {
    vcopy(p, bufaddr(t_src), 32);
    return 0;
}

var t_dst: [u8; 32];

fn main() -> u64 {
    t_put(9);
    t_fill(bufaddr(t_dst));
    return t_find(9);
}
