// expect: error 89
// == with a folded variant cannot tell Genesis from T0 either.
enum Fork { None, T0 folded, T1, }
var gas_tempo: Fork;
fn main() -> u64 {
    gas_tempo = Fork.T1;
    if Fork.T0 == gas_tempo {
        return 1;
    }
    return 0;
}
