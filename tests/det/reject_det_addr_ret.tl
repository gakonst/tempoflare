// The address comes back from a function that returns arena memory (the
// taint follows returns and globals): 204.
// Expected: tl0c: error 204 line 9
@deterministic;
var buf: u64;
fn get_buf() -> u64 { return buf; }
fn init() -> u64 { buf = arena_alloc(4096); return 0; }
fn h() -> u64 {
    return get_buf() >> 12;
}
fn main() -> u64 { init(); return h() & 0; }
@legacy;
