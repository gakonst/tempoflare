// expect: error duplicate value in Gas: Gas.Low, Gas.Mid
enum Halt { None, Revert, OutOfGas, StackUnderflow, InvalidJump, NonceOverflow, }
enum TraceKind { Call, Create, }
var tr_halt: u64;
fn tr_fail(h: Halt) -> u64 {
    tr_halt = h;
    return 0;
}
enum Gas { Low = 2, Mid = 1 + 1, }
fn f() -> u64 {
    return 0;
}
fn main() -> u64 {
    return f();
}
@legacy;
