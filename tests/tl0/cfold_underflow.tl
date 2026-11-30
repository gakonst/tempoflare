// expect: trap
// A constant chain that would underflow inside a comparison traps too.
fn main() -> u64 {
    let x = 1;
    if x >= 16 - 17 {
        return 0;
    }
    return 1;
}
@legacy;
