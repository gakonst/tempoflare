// expect: trap
// A constant difference that would borrow is not folded: it traps at run time.
const A = 3;
fn main() -> u64 {
    return A - 4;
}
@legacy;
