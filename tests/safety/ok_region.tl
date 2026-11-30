// Region facts (tl0c/region.tl): raw loads and stores through a
// parameter, a global array's address and an arena block, each proven
// inside its region with no attribute (checks are on by default). put_word
// and get_last require 32 bytes at p, which every call proves. Runs: exit 42.
var buf: [u8; 32];

fn put_word(p: u64, v: u64) -> u64 {
    store64(p, v);
    store64(p + 8, v);
    store64(p + 16, v);
    store64(p + 24, v);
    return 0;
}

fn get_last(p: u64) -> u64 {
    let q = p + 24;
    return load64(q);
}

fn byte_at(p: u64, i: u64) -> u64 {
    if i >= 32 {
        return 0;
    }
    return load8(p + i);
}

@init @trusted("arena allocation at init") fn block() -> u64 {
    return arena_alloc(64);
}

fn main() -> u64 {
    put_word(buf, 40);
    let a = block();
    put_word(a, 1);
    put_word(a + 32, 2);
    let x = get_last(buf) & 63;
    let y = get_last(a + 32) & 3;
    let z = byte_at(a, 31) & 255;
    return x + y + z;
}
