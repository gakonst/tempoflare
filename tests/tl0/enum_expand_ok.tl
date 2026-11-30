// expect: exit 34
// An @expand function's call is its expression with each parameter
// replaced by its argument: an argument its parameter names once may be a
// call (evaluated where it stands, once), one named twice is a name, and
// an argument may itself call an @expand function.
var calls: u64;
fn bump(x: u64) -> u64 {
    calls = 1;
    return x;
}
@expand fn plus1(x: u64) -> u64 { return x + 1; }
@expand fn between(x: u64, lo: u64, hi: u64) -> u64 { return lo <= x && x < hi; }
fn main() -> u64 {
    let a = plus1(bump(4));
    let b = 7;
    let r = 0;
    if between(b, 5, 9) {
        r = r + 10;
    }
    if between(b, 8, 9) == 0 {
        r = r + 20;
    }
    return r + a + plus1(plus1(calls)) - 4;
}
