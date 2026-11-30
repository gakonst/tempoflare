// expect: error comparing Fork with a number or plain const
// A fork gate written against a bare number (T11's ordinal), which silently
// moves when a fork is inserted before it (T1A..T1C were): a gate names its
// fork, and ordered comparisons between two kinds are checked too.
enum Fork { None, T0, T1, T2, T11, T12, }
var gas_tempo: Fork;
fn gas_set_fork(tempo: Fork) -> u64 {
    gas_tempo = tempo;
    return 0;
}
fn f(x: u64) -> u64 {
    if gas_tempo >= 4 {
        return 1;
    }
    return x;
}
fn main() -> u64 {
    return f(0);
}
