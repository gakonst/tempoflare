#![mut_checked]
// tl0c: error 182: a for loop's variable is not mut either.
fn main() -> u64 {
    let mut s = 0;
    for i in 0..10 {
        s = s + i;
        i = i + 1;
    }
    return s;
}
@legacy;
