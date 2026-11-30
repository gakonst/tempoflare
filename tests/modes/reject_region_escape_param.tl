// tl0c: error 191 line 36.
// keep lets its parameter escape (inferred: it stores it in a global), so
// passing it a region's value is 191 at the call.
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

var kept: u64;

fn keep(p: u64) -> u64 {
    kept = p;
    return 0;
}

fn main() -> u64 {
    let b = tx_alloc(8);
    keep(b);
    tx_reset();
    return 0;
}
@legacy;
