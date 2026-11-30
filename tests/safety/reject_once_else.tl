// A @once guard block with an else: the else runs on every call after
// the first, so the shape is not a region that runs once (73).
var ready: u64;
var tab: u64;
var last: u64;

@once fn init(a: u64) -> u64 {
    if ready == 0 {
        tab = arena_alloc(64);
        ready = 1;
    } else {
        last = a;
    }
    return 0;
}

@run fn on_msg(a: u64) -> u64 {
    init(a);
    store64(tab, a);
    return load64(tab);
}

fn main() -> u64 {
    let i = 0;
    let r = 0;
    while i < 8 fuel 8 {
        r = on_msg(i);
        i = i + 1;
    }
    return r;
}
// Unproven raw accesses are 65 in checked code; @once applies either way.
@legacy;
