// Identity defaults for the reduction hooks of mc.tl and mc_hc.tl: no
// symmetry reduction, every action id is a candidate, no ample sets. Build it
// in place of a protocol's own hook file (e.g. proto/simplex_sym.tl).

fn proto_canon(addr: u64) -> u64 {
    return 0;
}

fn proto_next_action(a: u64) -> u64 {
    return a;
}

fn proto_ample() -> u64 {
    return 0;
}

@deterministic;
