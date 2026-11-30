// A full table is fatal through a function that traps rather than exits
// (spf's rt_fatal divides by 0): capck counts it as never returning.
// Runs: exit 1
const MAX_ATOMS = 4;
var a_kind: [u64; MAX_ATOMS];
@capacity(MAX_ATOMS, fatal) var n_atoms: u64;
var fatal_code: u64;

@trusted("traps with code: it never returns") fn trap_fatal(code: u64) -> u64 {
    fatal_code = code;
    let z = 0;
    return code / z;
}

fn add_atom(kind: u64) -> u64 {
    if n_atoms == MAX_ATOMS {
        trap_fatal(45);
    }
    a_kind[n_atoms] = kind;
    n_atoms = n_atoms + 1;
    return n_atoms - 1;
}

fn main() -> u64 {
    add_atom(1);
    return n_atoms;
}

@legacy;
