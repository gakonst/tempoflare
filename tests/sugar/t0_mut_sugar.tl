#![mut_checked]
// sugar: let mut, and #![mut_checked]: in this file a let without mut is
// never assigned (182), nor a for loop's variable. Parameters may be
// declared mut (and assigned either way). Runs: exit 0.
var g: u64;
fn f(mut a: u64, b: u64) -> u64 {
    let mut s = a;
    let k = b * 2;
    s = s + k;
    a = a + 1;
    g = s;
    for i in 0..3 {
        let mut t = i;
        t += 1;
        s += t;
    }
    if s > 0 {
        let s = 1;
        g = g + s;
    }
    return s + a;
}
fn main() -> u64 {
    if f(1, 2) != 11 + 2 || g != 6 {
        return 1;
    }
    return 0;
}
#![legacy]
