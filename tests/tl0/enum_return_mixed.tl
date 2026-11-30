// expect: error expected Halt, found TraceKind
enum Halt { None, Revert, OutOfGas, StackUnderflow, InvalidJump, NonceOverflow, }
enum TraceKind { Call, Create, }
var tr_halt: u64;
fn tr_fail(h: Halt) -> u64 {
    tr_halt = h;
    return 0;
}
fn g() -> Halt {
    return TraceKind.Create;
}
fn f() -> u64 {
    return g();
}
fn main() -> u64 {
    return f();
}
@legacy;
