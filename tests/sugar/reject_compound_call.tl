// tl0c: error 184: a compound assignment's place is a name or an element
// with no call (its place would be evaluated twice).
var arr: [u64; 4];
fn idx() -> u64 {
    return 1;
}
fn main() -> u64 {
    arr[idx()] += 1;
    return 0;
}
@legacy;
