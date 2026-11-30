// Shift counts at the edge, 63: x << b and x >> b with b proven at most
// 63 are no trap sites, (x & 1) << 63 keeps its exact range [0, 2^63],
// and x >> 63 of an x at least 2^63 is exactly 1. The rule mutation test
// (63 as a strict bound, or the range dropped at 63) rejected these.
// Runs: exit 0.
var a: [u64; 3];

fn shl(x: u64, b: u64) -> u64 {
    if b <= 63 {
        return x << b;
    }
    return 0;
}

fn shr(x: u64, b: u64) -> u64 {
    if b <= 63 {
        return x >> b;
    }
    return 0;
}

fn top(x: u64) -> u64 {
    let y = (x & 1) << 63;
    return a[y >> 62];
}

fn one(x: u64) -> u64 {
    if x >= 9223372036854775808 {
        return (x >> 63) - 1;
    }
    return 0;
}

fn main() -> u64 {
    return shl(1, 63) >> 63 ^ shr(1, 63) ^ top(1) ^ one(9223372036854775808) ^ 1;
}
