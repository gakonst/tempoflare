// expect: error arm TraceKind.Call in match on Halt
enum Halt { None, Revert, OutOfGas, StackUnderflow, InvalidJump, NonceOverflow, }
enum TraceKind { Call, Create, }
var tr_halt: u64;
fn tr_fail(h: Halt) -> u64 {
    tr_halt = h;
    return 0;
}
fn f() -> u64 {
    let h = Halt.OutOfGas;
    match h {
        Halt.None => { return 1; }
        TraceKind.Call => { return 2; }
        _ => { return 3; }
    }
    return 0;
}
fn main() -> u64 {
    return f();
}
@legacy;
