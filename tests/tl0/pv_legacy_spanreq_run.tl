// expect: exit 7
// An inferred requirement no call proves is not checked on entry: rd's
// load reaches q + n - 1, with n bounded only by its @span (n <= 2^47), so
// q needs 2^47 bytes, which no region has and main's call does not prove.
// Such a requirement keeps rd's region-proven sums' traps (tl0c/safety.tl
// sf_pv_taint) and compiles nothing at entry: the call, whose arguments
// are small and valid, runs. Only the span length is checked on entry
// (n <= 2^47, gen.tl t0_span_entry), which 4 meets.
var buf: [u8; 64];
@span(p, n) fn rd(p: u64, n: u64, q: u64) -> u64 {
    if n == 0 {
        return 0;
    }
    return load8(q + (n - 1));
}
fn main() -> u64 {
    buf[3] = 7;
    return rd(bufaddr(buf), argc() + 3, bufaddr(buf));
}
@legacy;
