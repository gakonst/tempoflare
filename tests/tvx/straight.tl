// tvx: mix strict
// tvx: sel strict
// Straight-line code and branches with no trap the checker elides: the
// wrapping ops, bit ops and comparisons, if / else if / else.
fn mix(a: u64, b: u64) -> u64 {
    let x = wadd(a, b) ^ (a & b);
    let y = (x | 7) ^ wmul(a, 3);
    return wsub(y, b);
}

fn sel(a: u64, b: u64) -> u64 {
    if a < b {
        return 1;
    } else if a == b {
        return 2;
    }
    return 3;
}

fn main() -> u64 {
    return sel(mix(argc(), 5), 9);
}
