// expect: exit 7
// Gates through the predicates (@expand: each call is the comparison it
// names), a value made by a gate function, and comparisons in the enum's
// own file all compile.
enum Fork gate(mk) { None, T0, T1, T2, T3, }
var gas_tempo: Fork;
@expand fn tempo_at(f: Fork) -> u64 { return gas_tempo >= f; }
@expand fn tempo_before(f: Fork) -> u64 { return gas_tempo < f; }
@expand fn fork_at(have: Fork, f: Fork) -> u64 { return have >= f; }
fn mk(x: u64) -> Fork {
    if x > 4 {
        return Fork.None;
    }
    return Fork(x);
}
fn home(f: Fork) -> u64 {
    return f == Fork.T3;
}

fn main() -> u64 {
    gas_tempo = mk(4);
    let r = 0;
    if tempo_at(Fork.T2) {
        r = r + 1;
    }
    if tempo_before(Fork.T3) == 0 {
        r = r + 2;
    }
    if fork_at(mk(4), Fork.T1) && home(gas_tempo) {
        r = r + 4;
    }
    if tempo_at(Fork.None) == 0 {
        r = r + 8;
    }
    return r;
}
