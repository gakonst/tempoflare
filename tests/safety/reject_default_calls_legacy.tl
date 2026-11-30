// A checked function may call only checked or @trusted ones. This is two
// files (the 0x1c file separator after the first): a @legacy one with
// raw_get, and one checked by default whose main calls it past a's end.
// Expected: tl0c: error 66 line 13 (the call to raw_get)
var a: [u64; 8];

fn raw_get(i: u64) -> u64 {
    return a[i];
}
@legacy;

fn main() -> u64 {
    return raw_get(9);
}
