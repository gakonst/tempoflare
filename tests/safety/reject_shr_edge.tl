// x >> 63 of any u64 is 0 or 1, so a[x >> 63] needs two elements. The
// rule mutation test (the high bound dropped to 0 at a count of 63)
// accepted this program, which traps for x = 2^64 - 1.
var a: [u64; 1];

fn f(x: u64) -> u64 {
    return a[x >> 63];
}

fn main() -> u64 {
    return f(18446744073709551615);
}
