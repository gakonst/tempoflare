// expect: error comparing Halt with TraceKind
enum Halt { None, Revert, OutOfGas, StackUnderflow, InvalidJump, NonceOverflow, }
enum TraceKind { Call, Create, }
var tr_halt: u64;
fn tr_fail(h: Halt) -> u64 {
    tr_halt = h;
    return 0;
}
fn f() -> u64 {
    let h = Halt.None;
    if h == TraceKind.Call {
        return 1;
    }
    return 0;
}
fn main() -> u64 {
    return f();
}
@legacy;
