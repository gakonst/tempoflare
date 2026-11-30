// expect: error no variant Jump in Halt
enum Halt { None, Revert, OutOfGas, StackUnderflow, InvalidJump, NonceOverflow, }
enum TraceKind { Call, Create, }
var tr_halt: u64;
fn tr_fail(h: Halt) -> u64 {
    tr_halt = h;
    return 0;
}
fn f() -> u64 {
    return tr_fail(Halt.Jump);
}
fn main() -> u64 {
    return f();
}
@legacy;
