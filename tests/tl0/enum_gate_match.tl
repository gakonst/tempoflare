// expect: error 161
// A match is a comparison too: outside the gated enum's file it is error 161.
enum Fork gate(mk) { None, T0, T1, T2, }
var gas_tempo: Fork;
fn mk(x: u64) -> Fork {
    return Fork(x);
}

fn main() -> u64 {
    gas_tempo = mk(2);
    match gas_tempo {
        Fork.T2 => { return 1; }
        _ => { return 0; }
    }
    return 0;
}
