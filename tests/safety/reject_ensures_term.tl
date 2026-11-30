// @ensures: a term that is not one token (x + 1) is malformed.
// Expected: tl0c: error 134 line 3: @ensures term is not result, a parameter, a scalar global, a number, a const or old(x)
@ensures(result <= x + 1)
fn inc(x: u64) -> u64 {
    return x;
}

fn main() -> u64 {
    return inc(0);
}
