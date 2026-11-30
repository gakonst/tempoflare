// Stages flow forward: consts and fork- or chain-stage values go where a
// later stage is declared, a block-stage global into a transaction-stage
// computation, and unstaged values anywhere.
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

@stage(chain) const CHAIN_ID = 9;
@stage(block) var basefee: u64;
var unstaged: u64;

@stage(return: block) fn fee() -> u64 {
    return wmul(basefee, 2);
}

@stage(tok: tx, return: tx) fn charge(tok: u64) -> u64 {
    let f = wadd(fee(), CHAIN_ID);
    return wadd(f, tok);
}

fn main() -> u64 {
    basefee = 3;
    unstaged = 4;
    basefee = unstaged;
    t_put(CHAIN_ID);
    if t_find(CHAIN_ID) != 1 {
        return 1;
    }
    if charge(1) != 18 {
        return 1;
    }
    return 0;
}
