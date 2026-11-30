#![mut_checked]
// tl0c: error 182: under #![mut_checked] a let without mut is not assigned.
fn main() -> u64 {
    let mut a = 1;
    let b = 2;
    a = a + b;
    b += 1;
    return a;
}
@legacy;
