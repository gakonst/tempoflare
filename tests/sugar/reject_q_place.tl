// tl0c: error 181: ? only ends a let, an assignment or an expression
// statement (here it is inside a call's argument).
fn get(x: u64) -> u64 {
    return x;
}
fn main() -> u64 {
    let v = get(get(1)?);
    return v;
}
@legacy;
