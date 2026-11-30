// expect: error _ arm after every variant
enum Halt { None, Revert, OutOfGas, StackUnderflow, InvalidJump, NonceOverflow, }
enum TraceKind { Call, Create, }
var tr_halt: u64;
fn tr_fail(h: Halt) -> u64 {
    tr_halt = h;
    return 0;
}
fn f() -> u64 {
    let k = TraceKind.Call;
    match k {
        TraceKind.Call => { return 1; }
        TraceKind.Create => { return 2; }
        _ => { return 3; }
    }
    return 0;
}
fn main() -> u64 {
    return f();
}
@legacy;
