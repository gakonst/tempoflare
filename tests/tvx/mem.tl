// tvx: put strict
// tvx: get ok
// tvx: at assumed
// Global scalars and arrays: a checked index's bounds trap kept (put),
// an index proven by its if (get) and one proven only by a @pre every
// caller meets, with no entry check (at: the checker's fact assumed).
var t: [u64; 8];
var n: u64;

@trusted("test: a checked index that traps past the array") fn put(i: u64, v: u64) -> u64 {
    t[i] = v;
    n = v;
    return n;
}

fn get(i: u64) -> u64 {
    if i < 8 {
        return t[i];
    }
    return 0;
}

@pre(i < 8) fn at(i: u64) -> u64 {
    return t[i];
}

@trusted("test: put's index from argc") fn main() -> u64 {
    let a = put(argc(), 4);
    return wadd(wadd(a, get(argc())), at(3));
}
