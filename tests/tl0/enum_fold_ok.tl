// expect: exit 0
// A folded variant is still a value (assigned, passed, returned), and gates
// on the other variants and on the predicate compile.
enum Fork { None, T0 folded, T1, T2, }
var gas_tempo: Fork;
var gas_genesis: u64;
fn set(f: Fork) -> u64 {
    gas_tempo = f;
    return 0;
}
fn first() -> Fork {
    return Fork.T0;
}
fn tempo_is_t0() -> u64 {
    return gas_tempo != Fork.None && gas_genesis == 0;
}
fn main() -> u64 {
    set(first());
    gas_genesis = 1;
    if tempo_is_t0() {
        return 1;
    }
    gas_genesis = 0;
    if tempo_is_t0() == 0 || gas_tempo >= Fork.T1 {
        return 2;
    }
    return 0;
}
