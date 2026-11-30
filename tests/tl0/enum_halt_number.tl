// expect: error expected Halt, found a number or plain const
// A bad JUMP recorded by number: 3 is StackUnderflow, not InvalidJump (the
// trace named a bad jump destination as a stack underflow). A halt is
// named by its variant.
enum Halt { None, Revert, OutOfGas, StackUnderflow, InvalidJump, NonceOverflow, }
enum TraceKind { Call, Create, }
var tr_halt: u64;
fn tr_fail(h: Halt) -> u64 {
    tr_halt = h;
    return 0;
}
fn f() -> u64 {
    return tr_fail(3);
}
fn main() -> u64 {
    return f();
}
@legacy;
