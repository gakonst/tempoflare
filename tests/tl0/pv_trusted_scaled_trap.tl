// expect: trap
// A scaled @span(p, n * 8) an unchecked caller does not meet: main
// (@trusted) passes n = 2^61, so 8n wraps to 0, and an i whose i * 8 wraps.
// The checker bounds n by 2^47 / 8 on entry, which proves i * 8 cannot
// overflow; atw checks n <= 2^44 on entry (tl0c/safety.tl sf_pv_sck,
// gen.tl t0_span_entry), so the call traps there.
@span(p, n * 8) fn atw(p: u64, n: u64, i: u64) -> u64 {
    if i < n {
        return p + i * 8;
    }
    return 0;
}

@trusted("test: an unchecked caller passing past atw's @span") fn main() -> u64 {
    return atw(15 + argc(), 2305843009213693952, 2305843009213693951) & 1;
}
