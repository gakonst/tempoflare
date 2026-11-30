// expect: error 161
// A gated enum (Fork, as exec/gas.tl declares it) is compared only in the
// file that declares it and in its gate functions: elsewhere a gate goes
// through the file's predicates, so a raw comparison of the fork counter
// does not compile.
enum Fork gate(mk) { None, T0, T1, T2, }
var gas_tempo: Fork;
@expand fn tempo_at(f: Fork) -> u64 { return gas_tempo >= f; }
fn mk(x: u64) -> Fork {
    return Fork(x);
}

fn main() -> u64 {
    gas_tempo = mk(3);
    if gas_tempo >= Fork.T2 {
        return 1;
    }
    return 0;
}
