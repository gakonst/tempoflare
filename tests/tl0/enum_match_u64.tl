// expect: error match on u64 (cast with Halt(x)) with arms of Halt
enum Halt { None, Revert, OutOfGas, StackUnderflow, InvalidJump, NonceOverflow, }
enum TraceKind { Call, Create, }
var tr_halt: u64;
fn tr_fail(h: Halt) -> u64 {
    tr_halt = h;
    return 0;
}
fn f() -> u64 {
    match tr_halt {
        Halt.None => { return 1; }
        _ => { return 3; }
    }
    return 0;
}
fn main() -> u64 {
    return f();
}
@legacy;
