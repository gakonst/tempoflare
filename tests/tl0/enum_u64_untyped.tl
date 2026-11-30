// expect: error expected Halt, found u64 (cast with Halt(x))
// An untyped u64 needs the explicit cast.
enum Halt { None, Revert, OutOfGas, StackUnderflow, InvalidJump, NonceOverflow, }
enum TraceKind { Call, Create, }
var tr_halt: u64;
fn tr_fail(h: Halt) -> u64 {
    tr_halt = h;
    return 0;
}
fn f() -> u64 {
    let x = tr_halt + 1;
    return tr_fail(x);
}
fn main() -> u64 {
    return f();
}
@legacy;
