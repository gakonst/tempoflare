// tl0c: error 192 line 35.
// A region's value passed to a function that may end the region (and
// whose parameter is not declared local, so it does not check its own
// reads): 192.
region Tx allocs by tx_alloc ends by tx_reset;
var tx_base: u64;
var tx_top: u64;

fn tx_alloc(n: u64) -> u64 {
    if tx_base == 0 {
        tx_base = arena_alloc(4096);
    }
    if n > 4096 || tx_top > 4096 - n {
        exit(3);
    }
    let p = tx_base + tx_top;
    tx_top = tx_top + n;
    return p;
}

// The region's end: no pointer into it is live (191, 192), so the reset
// is one store.
fn tx_reset() -> u64 {
    tx_top = 0;
    return 0;
}

fn step(p: u64) -> u64 {
    tx_reset();
    return load8(p);
}

fn main() -> u64 {
    let b = tx_alloc(8);
    step(b);
    return 0;
}
@legacy;
