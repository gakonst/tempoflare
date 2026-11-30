// A deterministic file that reads time and randomness only through its
// world's seam (clock: now_ns; rand: seed64): the seam's own bodies are the
// world (never roots), so it builds and checks clean.
@deterministic;
world os { clock: now_ns; rand: seed64; }
var ts: [u8; 16];
var rb: [u8; 8];
fn now_ns() -> u64 {
    syscall6(228, 1, bufaddr(ts), 0, 0, 0, 0);
    return load64(bufaddr(ts));
}
fn seed64() -> u64 {
    syscall6(318, bufaddr(rb), 8, 0, 0, 0, 0);
    return load64(bufaddr(rb));
}
fn step(x: u64) -> u64 { return x ^ (x >> 7); }
fn main() -> u64 {
    let t = now_ns();
    let s = seed64();
    return step(t ^ s) & 0;
}
@legacy;
