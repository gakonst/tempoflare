// tl0c: error 190 line 3.
// A region item naming something that is not a function: 190.
region Tx allocs by tx_alloc ends by nothing_here;

fn tx_alloc(n: u64) -> u64 {
    return arena_alloc(n);
}

fn main() -> u64 {
    return 0;
}
@legacy;
