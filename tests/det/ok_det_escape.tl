// The ratchet's escape: a file that says why it is not deterministic is no
// root, so its clock read is fine.
@nondeterministic("reads the wall clock for the log line");
var ts: [u8; 16];
fn now() -> u64 {
    syscall6(228, 0, bufaddr(ts), 0, 0, 0, 0);
    return load64(bufaddr(ts));
}
fn main() -> u64 { return now() & 0; }
@legacy;
