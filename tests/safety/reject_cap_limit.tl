// Past bug class: tlc's own fixed tables (tlc check's prover and parser
// tables) overflowed or failed with the wrong exit instead of a limit
// error. A table insert with no room check is refused.
// Expected: tl0c: error 73 line 12 (n_atoms + 1 is not proven <= MAX_ATOMS)
const MAX_ATOMS = 4;
var a_kind: [u64; MAX_ATOMS];
@capacity(MAX_ATOMS, fatal) var n_atoms: u64;

fn add_atom(kind: u64) -> u64 {
    let k = kind;
    a_kind[n_atoms % MAX_ATOMS] = k;
    n_atoms = n_atoms + 1; // <- error
    return n_atoms - 1;
}

fn main() -> u64 {
    add_atom(1);
    return n_atoms;
}

@legacy;
