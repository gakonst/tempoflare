// ok_memo: a @pure_in function whose argument is chain-stage is memoised
// per generation: once it answered for a key, it answers the same until the
// generation's ender returns. t_move is a grower that breaks the growers'
// contract (it moves a key), which shows the memo: the moved key is still
// found where it was, until another key takes the memo's one entry or
// t_reset ends the generation. A result of 0 (not found) is never kept.
// Runs: exit 0
gen Tg ends by t_reset grows by t_put, t_move protects t_key, t_n;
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

fn t_move(at: u64, k: u64) -> u64 {
    if at < 16 {
        t_key[at] = k;
    }
    return 0;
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
    t_put(7);
    t_put(9);
    let a = t_find(9);
    if a != 2 {
        return 1;
    }
    t_move(1, 5);
    let b = t_find(9);
    if b != 2 {
        return 2;
    }
    // one entry: 5 is a miss (the body finds it at 2) and replaces 9's
    if t_find(5) != 2 {
        return 3;
    }
    if t_find(9) != 0 {
        return 5;
    }
    t_reset();
    t_put(9);
    let c = t_find(9);
    if c != 1 {
        return 4;
    }
    return 0;
}
