// expect: error 162
// A parameter the body names twice takes a name, a number or a variant:
// a call there would run twice.
fn g() -> u64 {
    return 3;
}
@expand fn sq(x: u64) -> u64 { return x * x; }
fn main() -> u64 {
    return sq(g());
}
