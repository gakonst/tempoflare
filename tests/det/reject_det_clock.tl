// A deterministic function reaches clock_gettime through a helper that is
// not in the world's seam: 201 at the helper's syscall (the reach is
// transitive over the call graph).
// Expected: tl0c: error 201 line 8
var ts: [u8; 16];
world os { clock: now_ns; }
fn raw_now() -> u64 {
    syscall6(228, 1, bufaddr(ts), 0, 0, 0, 0);
    return load64(bufaddr(ts));
}
fn now_ns() -> u64 { return raw_now(); }
fn timeout_due(d: u64) -> u64 { return raw_now() > d; }
@deterministic fn on_tick(d: u64) -> u64 { return timeout_due(d); }
fn main() -> u64 { return on_tick(now_ns()) & 0; }
@legacy;
