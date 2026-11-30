// Runs: exit 0
// Locality: values from a region's allocator are local to it. They go to
// helpers that do not let them escape (inferred: sum only loads) or that
// declare them local (fill), and through a function whose result is
// declared local (mid), and nothing reads them after the region ends.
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

fn sum(p: u64, n: u64) -> u64 {
    let s = 0;
    let i = 0;
    while i < n fuel 4096 {
        s = s + load8(p + i);
        i = i + 1;
    }
    return s;
}

@mode(p: local) fn fill(p: u64, n: u64, v: u64) -> u64 {
    let i = 0;
    while i < n fuel 4096 {
        store8(p + i, v);
        i = i + 1;
    }
    return 0;
}

@mode(p: local, return: local) fn mid(p: u64) -> u64 {
    return p + 8;
}

fn handle(v: u64) -> u64 {
    let b = tx_alloc(32);
    fill(b, 32, v);
    let m = mid(b);
    store8(m, 0);
    let s = sum(b, 32);
    tx_reset();
    return s;
}

fn main() -> u64 {
    let a = handle(1);
    let b = handle(2);
    if a != 31 || b != 62 {
        return 1;
    }
    return 0;
}
@legacy;
