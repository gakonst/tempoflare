// @once (tl0c/safety.tl, error 73): a first-use initializer whose guard
// var is reset elsewhere runs again, so it is not once: here a "reset"
// clears the flag on every message and init allocates per message.
// Expected: tl0c: error 73 line 21 (ready = 0 outside init's region)
var ready: u64;
var tab: u64;

@once fn init() -> u64 {
    if ready == 1 {
        return 0;
    }
    ready = 1;
    tab = arena_alloc(64);
    return 0;
}

@run fn on_msg(n: u64) -> u64 {
    init();
    store64(tab, n);
    if n == 7 {
        ready = 0; // <- error
    }
    return 0;
}

fn main() -> u64 {
    let i = 0;
    while i < 10 fuel 10 {
        on_msg(i);
        i = i + 1;
    }
    return 0;
}
@legacy;
