// expect: error 162
// An @expand function's body is one return of an expression.
@expand fn f(x: u64) -> u64 {
    let y = x + 1;
    return y;
}
fn main() -> u64 {
    return f(1);
}
