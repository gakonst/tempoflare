// Past bug class (e): a reachable trap in consensus code. The average fee
// of a block divided by its transaction count, and an empty block divided
// by zero.
// Expected: tl0c: error 65 line 6 (total / count with count possibly 0)
@total fn avg_fee(total: u64, count: u64) -> u64 {
    return total / count; // <- error
}

fn main() -> u64 {
    return avg_fee(100, 4);
}
@legacy;
