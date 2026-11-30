// @once and guarded blocks (tl0c/safety.tl, error 73 and 74): what the
// validator's voter path does now that sx_on_* are @run. A first-use
// initializer allocates once (@once: the guard var is set only in its
// region); a buffer made on first use inside another function ("if P == 0"
// with P assigned an allocation) and a buffer grown only when a request
// outgrows its recorded capacity ("if cap[s] < n") are not run-phase
// allocation either.
// Runs: exit 45
const N = 4;
var ready: u64;
var tab: u64;
var tmp: u64;
var raw: [u64; 4];
var cap: [u64; 4];

@once fn init() -> u64 {
    if ready == 1 {
        return 0;
    }
    ready = 1;
    tab = arena_alloc(8 * N);
    return 0;
}

@mem_grow("the high-water idiom under test, not its growth (215)") fn keep(s: u64, p: u64, n: u64) -> u64 {
    if cap[s] < n || raw[s] == 0 {
        raw[s] = arena_alloc(n + 64);
        cap[s] = n + 64;
    }
    store8(raw[s], load8(p));
    return raw[s];
}

@run fn on_msg(s: u64, n: u64) -> u64 {
    init();
    if tmp == 0 {
        tmp = arena_alloc(256);
    }
    store8(tmp, n);
    keep(s % N, tmp, n);
    store64(tab + 8 * (s % N), n);
    return load8(raw[s % N]);
}

fn main() -> u64 {
    let i = 0;
    let t = 0;
    while i < 8 fuel 8 {
        t = t + on_msg(i, 1 + i % 3);
        i = i + 1;
    }
    return t + 30;
}
@legacy;
