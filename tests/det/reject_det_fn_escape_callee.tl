// The escape covers its own body only: a deterministic caller's own clock
// read is still 201.
// Expected: tl0c: error 201 line 12
@deterministic;
var ts: [u8; 16];
@nondeterministic("reads the wall clock for the log line") fn now() -> u64 {
    syscall6(228, 0, bufaddr(ts), 0, 0, 0, 0);
    return load64(bufaddr(ts));
}
fn step(x: u64) -> u64 {
    let a = now() & 0;
    syscall6(228, 0, bufaddr(ts), 0, 0, 0, 0);
    return (x & 255) + a;
}
fn main() -> u64 { return step(3) & 0; }
@legacy;
