// getrandom(2) of 9 bytes into an 8-byte global: unproven (65).
// Expected: tl0c: error 65 line 5
var rb: [u8; 8];
@total fn rnd() -> u64 {
    return syscall6(318, bufaddr(rb), 9, 0, 0, 0, 0);
}
fn main() -> u64 { return rnd() & 0; }
@legacy;
