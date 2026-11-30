// tl0c: error 180: a for loop's bound must be a constant (a literal, a
// const, u64::MAX or an expression of them) unless the loop says its fuel.
fn sum(n: u64) -> u64 {
    let s = 0;
    for i in 0..n {
        s = s + i;
    }
    return s;
}
fn main() -> u64 {
    return sum(3);
}
@legacy;
