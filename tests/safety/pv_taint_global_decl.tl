// Taint rule 5 per span global for a declared one: dset stores its
// parameter into the declared span global d, and tset (@trusted) passes it
// a pointer with no span, so d's region rests on nothing and dload keeps
// its jb trap. Runs: exit 42.
var buf: [u8; 64];
@span(64) var d: u64;

@total @span(p, 64) fn dset(p: u64) -> u64 {
    d = p;
    return 0;
}

@trusted("test: a pointer with no span") fn tset(a: u64) -> u64 {
    return dset(a);
}

@total fn dload() -> u64 {
    if d == 0 {
        return 0;
    }
    return load8(d + 9);
}

fn main() -> u64 {
    tset(bufaddr(buf));
    return dload() ^ 42;
}
