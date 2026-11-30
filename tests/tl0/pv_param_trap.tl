// expect: trap
// A + of a parameter the checker cannot bound (its join over the calls
// includes argc()) keeps its carry check: the sum overflows and traps.
fn add2(a: u64, b: u64) -> u64 {
    return a + b;
}

fn main() -> u64 {
    return add2(18446744073709551615, argc());
}
@legacy;
