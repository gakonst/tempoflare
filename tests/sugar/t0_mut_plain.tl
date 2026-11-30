
// sugar: let mut, and #![mut_checked]: in this file a let without mut is
// never assigned (182), nor a for loop's variable. Parameters may be
// declared mut (and assigned either way). Runs: exit 0.
var g: u64;
fn f(a: u64, b: u64) -> u64 {
    let s = a;
    let k = b * 2;
    s = s + k;
    a = a + 1;
    g = s;
    let i = 0; while i < 3 fuel 3 {
        let t = i;
        t = t + 1;
        s = s + t;
    i = i + 1; }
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
@legacy;
