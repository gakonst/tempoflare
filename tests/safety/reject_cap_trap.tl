// trap_fatal's divisor is stored again before the division, so it may
// not be 0 and the function may return: the fatal policy is not carried
// out (74).
const MAX_ATOMS = 4;
var a_kind: [u64; MAX_ATOMS];
@capacity(MAX_ATOMS, fatal) var n_atoms: u64;
var fatal_code: u64;

@trusted("may return") fn trap_fatal(code: u64) -> u64 {
    let z = 0;
    z = fatal_code;
    return code / z;
}

fn add_atom(kind: u64) -> u64 {
    if n_atoms == MAX_ATOMS {
        let r = trap_fatal(45);
        return r;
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
