// sugar: generations as lifetimes. unit TEnt<'Tg>, gen 'Tg, #[pure_in('Tg)],
// #[cache('Tg)] and TEnt<'Tg> in signatures (tests/gens/ok_memo.tl and
// ok_cache.tl's shapes). Runs: exit 0.
gen 'Tg ends by t_reset grows by t_put protects t_key, t_n;
unit TEnt<'Tg>;
var t_key: [u64; 16];
#[capacity(16, fatal)] var t_n: u64;
#[cache('Tg)] var t_last: TEnt<'Tg>;
#[cache('Tg)] var t_seen: [TEnt<'Tg>; 2];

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

#[pure_in('Tg)] #[stage(k: chain)] fn t_find(k: u64) -> TEnt<'Tg> {
    let i = 0;
    while i < t_n && i < 16 fuel 16 {
        if t_key[i] == k {
            return i + 1;
        }
        i = i + 1;
    }
    return 0;
}

fn keep(e: TEnt<'Tg>) -> u64 {
    t_last = e;
    t_seen[1] = e;
    return 0;
}

fn main() -> u64 {
    t_put(7);
    t_put(9);
    let a = t_find(9);
    if a != 2 {
        return 1;
    }
    keep(a);
    if t_last != 2 || t_seen[1] != 2 {
        return 2;
    }
    t_reset();
    if t_last != 0 || t_seen[1] != 0 {
        return 3;
    }
    t_put(9);
    if t_find(9) != 1 {
        return 4;
    }
    return 0;
}
#![legacy]
