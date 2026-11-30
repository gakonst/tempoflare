// expect: trap
// As pv_trusted_spanlen_trap with a constant length: big is inlined into
// main with n bound to the constant (gen.tl il_call), and its copy checks
// the bound on entry as the function does (gen.tl t0_span_entry reads the
// span with the bindings out of force, then loads n as the constant).
@span(p, n) fn big(p: u64, n: u64) -> u64 {
    return n * 65536;
}

@trusted("test: an unchecked caller passing a span past 2^47") fn main() -> u64 {
    return big(argc(), 1152921504606846976) & 1;
}
