// The fixed spelling of reject_attr_unknown.tl: @consensus, with credit's
// index and sum checked (amounts never exceed SUPPLY).
// Runs: exit 5.
const N = 4;
const SUPPLY = 1000000000000;
var bal: [u64; N];

@consensus fn credit(i: u64, v: u64) -> u64 {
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

fn main() -> u64 {
    credit(1, 5);
    credit(9, 5);
    return bal[1];
}
@legacy;
