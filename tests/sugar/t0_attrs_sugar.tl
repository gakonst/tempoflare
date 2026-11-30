// sugar: attributes written #[name(args)] / #[name], module ones #![name].
// Runs: exit 0. Plain twin: t0_attrs_plain.tl (the same program with @).
const N = 4;
const SUPPLY = 1000000000000;
var bal: [u64; N];
#[capacity(8, fatal)] var q_n: u64;
var q_v: [u64; 8];
#[range(100)] var lim: u64;

#[consensus] fn credit(i: u64, v: u64) -> u64 {
    if i >= N {
        return 0;
    }
    if v > SUPPLY {
        return 0;
    }
    let b = bal[i];
    if b > SUPPLY {
        return 0;
    }
    bal[i] = b + v;
    return 1;
}

#[total]
#[pre(i < N)]
fn get(i: u64) -> u64 {
    return bal[i];
}

#[trusted("a test push: exits when full")] fn push(v: u64) -> u64 {
    if q_n >= 8 {
        exit(9);
    }
    q_v[q_n] = v;
    q_n = q_n + 1;
    return 0;
}

#[total] #[must] fn half(v: u64) -> u64 {
    return v / 2;
}

#[effect(ledger)] fn raw_set(v: u64) -> u64 {
    if v < 100 {
        lim = v;
    }
    return 0;
}

#[grant(ledger)] fn set_lim(v: u64) -> u64 {
    if v > 50 {
        return 0;
    }
    raw_set(v);
    return 1;
}

#[bound(100000)] fn main() -> u64 {
    credit(1, 5);
    credit(9, 5);
    push(3);
    set_lim(7);
    if get(1) != 5 || half(10) != 5 || q_n != 1 || lim != 7 {
        return 1;
    }
    return 0;
}
#![legacy]
