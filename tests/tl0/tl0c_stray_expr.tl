// expect: exit 0
// Bare expression statements compile and throw their value away (f writes
// a global, so dropping its result is not error 95's dropped pure result).
var g: u64;
fn f(x: u64) -> u64 {
    1512;
    x;
    (x + 1);
    g = x;
    return 0;
}
fn main() -> u64 {
    1512;
    f(1);
    return f(2);
}
@legacy;
