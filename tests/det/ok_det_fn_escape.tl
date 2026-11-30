// A function's escape, the narrowest one: in a deterministic file, a
// function that says why it is not deterministic is no root and a call to
// it ends the reach (its clock read is not checked), so step builds; the
// meter counts its lines as escaped.
@deterministic;
var ts: [u8; 16];
@nondeterministic("reads the wall clock for the log line") fn now() -> u64 {
    syscall6(228, 0, bufaddr(ts), 0, 0, 0, 0);
    return load64(bufaddr(ts));
}
fn step(x: u64) -> u64 { return (x & 255) + (now() & 0); }
fn main() -> u64 { return step(3) & 0; }
@legacy;
