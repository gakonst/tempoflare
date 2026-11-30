// kv_rng.tl: splitmix64, the deterministic RNG of the store's DST. The
// state is one u64 word in memory (an arena address), so several
// independent streams (workload, disk faults) can run side by side.

@deterministic;

@total @span(st, 8) fn kvr_seed(st: u64, seed: u64) -> u64 {
    store64(st, wmul(seed, 0x9E3779B97F4A7C15) ^ 0xD1B54A32D192ED03);
    return 0;
}

@total @span(st, 8) fn kvr_next(st: u64) -> u64 {
    let s = wadd(load64(st), 0x9E3779B97F4A7C15);
    store64(st, s);
    let z = s;
    z = wmul(z ^ (z >> 30), 0xBF58476D1CE4E5B9);
    z = wmul(z ^ (z >> 27), 0x94D049BB133111EB);
    return z ^ (z >> 31);
}

// Uniform-ish in 0..n-1 (n > 0; modulo bias is irrelevant here).
@total @span(st, 8) @pre(n > 0) fn kvr_below(st: u64, n: u64) -> u64 {
    return kvr_next(st) % n;
}
