// Guarded blocks (tl0c/safety.tl, error 74): a buffer grown only when a
// request outgrows its recorded capacity is not run-phase allocation, but
// clearing the capacity on the run path makes the next request allocate
// again: a per-message leak.
// Expected: tl0c: error 74 line 17 (bcap = 0 outside a block on it)
var buf: u64;
var bcap: u64;

@mem_grow("the high-water idiom under test, not its growth (215)") fn keep(p: u64, n: u64) -> u64 {
    if bcap < n {
        buf = arena_alloc(n + 64);
        bcap = n + 64;
    }
    store8(buf, load8(p));
    // forget the buffer once the message is handled
    if n > 0 {
        bcap = 0; // <- error
    }
    return buf;
}

@run fn on_msg(p: u64, n: u64) -> u64 {
    return keep(p, n);
}

fn main() -> u64 {
    let m = arena_alloc(32);
    let i = 0;
    while i < 10 fuel 10 {
        on_msg(m, 8);
        i = i + 1;
    }
    return 0;
}
@legacy;
