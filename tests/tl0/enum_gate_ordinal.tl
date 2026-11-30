// expect: error 82
// A hardfork ordinal (Genesis 0, T0 1, ..) is not a Fork (None 0 for plain
// Ethereum): comparing one with a Fork predicate does not compile, as the
// proposer's pr_shf and fee classes once did (node/propose.tl): the ordinal
// asks the ordinal's predicates or becomes a Fork through its maker.
enum Fork gate(na_tempo) { None, T0, T1, T2, }
enum Hardfork gate(na_tempo) { Genesis, T0, T1, T2, }
@expand fn fork_at(have: Fork, f: Fork) -> u64 { return have >= f; }
@expand fn hf_at(h: Hardfork, k: Hardfork) -> u64 { return h >= k; }
fn na_tempo(hf: Hardfork) -> Fork {
    if hf == Hardfork.Genesis {
        return Fork.T0;
    }
    return Fork(hf);
}

fn fee(hf: Hardfork) -> u64 {
    return fork_at(hf, Fork.T2);
}
fn main() -> u64 {
    return 0;
}
