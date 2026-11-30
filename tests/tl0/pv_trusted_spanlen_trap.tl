// expect: trap
// A @span length an unchecked caller does not meet: main (@trusted) passes
// a base that a 2^60-byte span does not wrap from, but no region is that
// long. The checker bounds a span's length by 2^47 / K on entry (region.tl
// rg_spans: mapped memory lies below 2^47), an interval that proves big's
// product cannot overflow, so big checks that bound on entry (tl0c/safety.tl
// sf_pv_sck, gen.tl t0_span_entry) and the call traps; without the check
// the product wraps to 65536 and main exits 0.
@span(p, n) fn big(p: u64, n: u64) -> u64 {
    return n * 65536;
}

@trusted("test: an unchecked caller passing a span past 2^47") fn main() -> u64 {
    return big(argc(), 1152921504606846976 + argc()) & 1;
}
