// @once region shapes the checker accepts: the region's first statement
// is a call (setup allocates, and it is region code, not run-phase reach),
// and the set of the guard var follows a nested block at the region's top
// level.
// Runs: exit 7
var ready: u64;
var tab: u64;
var last: u64;

fn setup() -> u64 {
    tab = arena_alloc(64);
    return 0;
}

@once fn init(a: u64) -> u64 {
    if ready == 0 {
        setup();
        if a > 3 {
            last = a;
        }
        ready = 1;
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
