// expect: error expected Halt, found TraceKind
// A value of another enum where a halt is expected.
enum Halt { None, Revert, OutOfGas, StackUnderflow, InvalidJump, NonceOverflow, }
enum TraceKind { Call, Create, }
var tr_halt: u64;
fn tr_fail(h: Halt) -> u64 {
    tr_halt = h;
    return 0;
}
fn f() -> u64 {
    return tr_fail(TraceKind.Call);
}
fn main() -> u64 {
    return f();
}
@legacy;
