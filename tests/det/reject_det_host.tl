// The seam ends the reach only at the seam function: calling the raw
// helper the seam wraps is still 200.
// Expected: tl0c: error 200 line 6
@deterministic;
world app { host: deliver; }
fn raw_send(x: u64) -> u64 { return syscall6(44, 3, x, 0, 0, 0, 0); }
fn deliver(x: u64) -> u64 { return raw_send(x); }
fn vote(x: u64) -> u64 { deliver(x); return raw_send(x); }
fn main() -> u64 { return vote(0) & 0; }
@legacy;
