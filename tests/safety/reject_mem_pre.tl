// Bounds-checked arena access: an index read from untrusted input reaches
// a typed accessor without a check, so the span bound is not proven.
// Expected: tl0c: error 72 line 9
@trusted("test copy of mem.tl") @pre(i < n) fn mem_ld64(base: u64, n: u64, i: u64) -> u64 {
    return load64(base + i * 8);
}

@consensus fn get(base: u64, n: u64, i: u64) -> u64 {
    return mem_ld64(base, n, i);
}

fn main() -> u64 {
    return 0;
}
@legacy;
