// expect: error 161
// A gated enum's value is made only in its file and its gate functions:
// a cast elsewhere (a driver picking its own fork) does not compile.
enum Fork gate(mk) { None, T0, T1, T2, }
var gas_tempo: Fork;
fn mk(x: u64) -> Fork {
    return Fork(x);
}

fn main() -> u64 {
    gas_tempo = Fork(3);
    return 0;
}
