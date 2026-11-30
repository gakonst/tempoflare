// expect: error match on Halt misses Halt.InvalidJump, Halt.NonceOverflow
// A match without _ must cover every variant.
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
        Halt.None | Halt.Revert => { return 1; }
        Halt.OutOfGas => { return 2; }
        Halt.StackUnderflow => { return 3; }
    }
    return 0;
}
fn main() -> u64 {
    return f();
}
@legacy;
