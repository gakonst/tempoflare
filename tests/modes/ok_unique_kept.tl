// Runs: exit 0
// What a kept load must not survive (tl0c/modes.tl md_cse_*): a store
// through the unique span itself, a label (the first load on a path not
// taken), a call. Each function reads a word, writes or calls, and reads
// it again; the second read must see the new value. main comes first,
// so the calls are not inlined (the kept loads are in the bodies).
var x: [u64; 4];
var y: [u64; 4];

fn main() -> u64 {
    y[1] = 1;
    if self_store(x, y) != 6 || x[0] != 6 {
        return 1;
    }
    if branch(x, y, 0) != 9 {
        return 2;
    }
    if after_call(x, y) != 77 {
        return 3;
    }
    if after_global(x, y) != 41 {
        return 4;
    }
    y[0] = 5;
    branch2(x, y, 1);
    y[0] = 6;
    if branch2(x, y, 0) != 6 {
        return 5;
    }
    return 0;
}

@span(d, 32, a, 32) @mode(a: unique) fn self_store(d: u64, a: u64) -> u64 {
    let v = load64(a + 8);
    store64(a + 8, v + 5);
    store64(d, load64(a + 8));
    return load64(a + 8);
}

@span(d, 32, a, 32) @mode(a: unique) fn branch(d: u64, a: u64, c: u64) -> u64 {
    if c == 1 {
        store64(d, load64(a));
    }
    store64(a, 9);
    return load64(a);
}

@span(d, 32, a, 32) @mode(a: unique) fn after_call(d: u64, a: u64) -> u64 {
    let v = load64(a + 16);
    poke();
    store64(d, v);
    return load64(a + 16);
}

@span(d, 32, a, 32) @mode(a: unique) fn after_global(d: u64, a: u64) -> u64 {
    let v = load64(a + 24);
    y[3] = 41;
    store64(d, v);
    return load64(a + 24);
}

// After after_call: a real call, not inlined.
fn poke() -> u64 {
    y[2] = 77;
    return 0;
}

// The first load only on a path not taken (c == 0): the join's label means
// nothing was kept there.
@span(d, 32, a, 32) @mode(a: unique) fn branch2(d: u64, a: u64, c: u64) -> u64 {
    if c == 1 {
        store64(d, load64(a));
    }
    return load64(a);
}
@legacy;
