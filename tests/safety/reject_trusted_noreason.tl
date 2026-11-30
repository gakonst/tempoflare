// @trusted needs its reason: bare @trusted is an attribute error.
// Expected: tl0c: error 60 line 4
var a: [u64; 8];
@trusted fn raw_get(i: u64) -> u64 {
    return a[i];
}

fn main() -> u64 {
    return raw_get(3);
}
