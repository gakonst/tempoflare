// A @once function may not declare a local of its guard var's name, even
// in an inner block after the set: the rule reads every "ready" in the
// body as the global guard, and a local of that name is 73.
var ready: u64;
var tab: u64;
var last: u64;

@once fn init(a: u64) -> u64 {
    if ready == 0 {
        ready = 1;
        tab = arena_alloc(64);
        if a > 3 {
            let ready = 9;
            last = ready;
        }
    }
    return a;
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
