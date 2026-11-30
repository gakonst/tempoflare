// expect: exit 0
// Ordered comparisons between a Fork and its variants compile.
enum Fork { None, T0, T1, T2, T11, T12, }
var gas_tempo: Fork;
fn gas_set_fork(tempo: Fork) -> u64 {
    gas_tempo = tempo;
    return 0;
}
fn f(hf: u64) -> u64 {
    gas_set_fork(Fork(hf));
    if gas_tempo >= Fork.T11 && gas_tempo < Fork.T12 {
        return 0;
    }
    return 1;
}
fn main() -> u64 {
    return f(4);
}
