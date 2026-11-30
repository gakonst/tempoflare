// expect: error expected Halt, found a number or plain const
// The same through an untyped const of the old TRH_* kind.
enum Halt { None, Revert, OutOfGas, StackUnderflow, InvalidJump, NonceOverflow, }
enum TraceKind { Call, Create, }
var tr_halt: u64;
fn tr_fail(h: Halt) -> u64 {
    tr_halt = h;
    return 0;
}
const TRH_JUMP = 3;
fn f() -> u64 {
    return tr_fail(TRH_JUMP);
}
fn main() -> u64 {
    return f();
}
@legacy;
