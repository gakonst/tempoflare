// expect: error rte_msgs misses Halt.NonceOverflow
// A halt added to the enum without its RPC message: every name table is
// indexed by the enum and must list each variant (before enums, a halt
// past the end of a '|' table read the next string or ran off it).
enum Halt { None, Revert, OutOfGas, StackUnderflow, InvalidJump, NonceOverflow, }
enum TraceKind { Call, Create, }
var tr_halt: u64;
fn tr_fail(h: Halt) -> u64 {
    tr_halt = h;
    return 0;
}
var rte_msgs: [u8; Halt] = {
    Halt.None => "",
    Halt.Revert => "execution reverted",
    Halt.OutOfGas => "out of gas",
    Halt.StackUnderflow => "stack underflow",
    Halt.InvalidJump => "invalid jump destination",
};
fn f() -> u64 {
    return 0;
}
fn main() -> u64 {
    return f();
}
@legacy;
