// An "if G == 1 { return ...; }" guard with a region that sets G to 7:
// G never equals 1 and the region runs on every call (73).
var ready: u64;
var tab: u64;

@once fn init(a: u64) -> u64 {
    if ready == 1 {
        return 0;
    }
    ready = 7;
    tab = arena_alloc(64);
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
