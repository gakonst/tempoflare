// @run(report): a block-path entry whose reach still allocates is counted,
// not refused. build0 compiles it (no 61); check0 lists the allocating
// function it reaches (runalloc), the first-use block's lazy site (kind
// grow) and the static line the meter reads (scripts/meter.sh).
// Runs: exit 6.
var buf: u64;
var cap: u64;
var tot: u64;

// a per-call allocation the report reach counts (runalloc)
fn fresh(n: u64) -> u64 {
    return arena_alloc(n);
}

// a high-water buffer (a lazy site, kind grow)
@mem_grow("the high-water idiom under test, not its growth (215)") fn keep(n: u64) -> u64 {
    if buf == 0 || cap < n {
        buf = arena_alloc(n);
        cap = n;
    }
    return buf;
}

@run(report) fn on_block(n: u64) -> u64 {
    let p = fresh(8);
    store64(p, n);
    let q = keep(8 * n);
    store64(q, load64(p));
    tot = tot + 1;
    return tot;
}

fn main() -> u64 {
    let i = 0;
    while i < 6 fuel 6 {
        on_block(i + 1);
        i = i + 1;
    }
    return tot;
}
@legacy;
