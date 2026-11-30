// A parameter's overflow need is not proven by an unchecked caller: f is
// checked by default and p0 + 8 can wrap; main is @trusted, so no call site
// proves p0 small, and f must not count as proven (the soundness fuzzer,
// fuzz_tlc sound, found this shape where an inferred need on p0 was taken
// as proven while a @trusted harness passed 2^64 - 1 and f trapped).
// Expected: tl0c: error 65 line 10 (p0 + 8)
var a: [u64; 4];

fn f(p0: u64) -> u64 {
    let v = p0 + 8; // <- error
    return v & 3;
}

@trusted("an unchecked caller") fn main() -> u64 {
    return a[f(18446744073709551615)];
}
