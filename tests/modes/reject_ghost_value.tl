// tl0c: error 197 line 5.
// A ghost let flowing into a real value: 197.
fn main() -> u64 {
    let m = ghost(3);
    let r = m + 1;
    return r - 4;
}
@legacy;
