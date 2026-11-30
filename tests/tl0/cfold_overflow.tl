// expect: trap
// A constant chain that would overflow is not folded: the code traps
// where it did.
const M = 18446744073709551615;
fn main() -> u64 {
    let x = 1;
    return x + (M + 1);
}
@legacy;
