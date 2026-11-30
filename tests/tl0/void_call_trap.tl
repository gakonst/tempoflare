// expect: trap
// A dropped call's value still runs when it can trap.
var g: u64;
fn f(a: u64) -> u64 {
    g = a;
    return a - 5;
}
fn main() -> u64 {
    f(argc());
    return 0;
}
@legacy;
