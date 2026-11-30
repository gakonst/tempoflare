// expect: error expected Fork, found u64 (cast with Fork(x))
// A block's hardfork ordinal (Genesis = 0) passed as the Fork it runs
// (Fork.None = 0 is plain Ethereum): the node maps one to the other in one
// place (exec/node_adapter.tl na_tempo, Genesis runs T0) and casts there.
enum Fork { None, T0, T1, T2, T11, T12, }
var gas_tempo: Fork;
fn gas_set_fork(tempo: Fork) -> u64 {
    gas_tempo = tempo;
    return 0;
}
fn f(hf: u64) -> u64 {
    return gas_set_fork(hf);
}
fn main() -> u64 {
    return f(0);
}
