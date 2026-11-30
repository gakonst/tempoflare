// The fix of reject_total_calls_partial.tl: credit is @total too (its index
// and sum are checked), so transfer's whole call tree is total.
// Runs: exit 7.
const N = 4;
const SUPPLY = 1000000000000;
var bal: [u64; N];

@total fn credit(i: u64, v: u64) -> u64 {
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

@consensus fn transfer(from: u64, to: u64, v: u64) -> u64 {
    if from >= N {
        return 0;
    }
    if to >= N {
        return 0;
    }
    let b = bal[from];
    if v > b {
        return 0;
    }
    bal[from] = b - v;
    return credit(to, v);
}

fn main() -> u64 {
    bal[0] = 10;
    transfer(0, 2, 7);
    transfer(0, 9, 1);
    transfer(0, 1, 50);
    return bal[2] + bal[1];
}
@legacy;
