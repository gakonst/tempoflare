// @range: a store that may break the promise, in a function with no
// attributes (the promise is global, so it is checked everywhere).
// Expected: tl0c: error 71 line 9
@range(255) var small: [u64; 4];
fn set(i: u64, v: u64) -> u64 {
    if i >= 4 {
        return 0;
    }
    small[i] = v;
    return 0;
}
fn main() -> u64 { return set(1, 300); }
@legacy;
