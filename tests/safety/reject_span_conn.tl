// A raw connection handle: devp2p connections now come from a slot pool
// (dw_conn(i) rebuilds slot i's span), so the old rx_conn(c), which made
// any nonzero value an RLPx connection span, is gone; a raw 1 where a
// connection span is needed is rejected.
// Expected: tl0c: error 65 line 16 (the call use(1))
const CS = 64;
var pool: [u8; 256];

@span(c, CS) fn use(c: u64) -> u64 {
    return load8(c) ^ load8(c + CS - 1);
}

fn main() -> u64 {
    // a pool slot is a proven span; the raw handle 1 is not
    let a = use(pool);
    return a + use(1);
}
