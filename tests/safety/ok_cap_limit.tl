// The fix for reject_cap_limit.tl, as tlc's tables do it: a full table is
// a limit error through a function that never returns (fail_m -> exit), the
// declared fatal policy.
// Runs: exit 1
const MAX_ATOMS = 4;
var a_kind: [u64; MAX_ATOMS];
@capacity(MAX_ATOMS, fatal) var n_atoms: u64;

fn fail_m(code: u64) -> u64 {
    exit(code);
    return 0;
}

fn add_atom(kind: u64) -> u64 {
    if n_atoms == MAX_ATOMS {
        fail_m(45);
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
