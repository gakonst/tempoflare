// getrandom(2) is a typed syscall: n bytes at b, here an 8-byte global, so
// the function is @total (the node's rand seam, node/hex.tl nd_random64).
var rb: [u8; 8];
@total fn rnd() -> u64 {
    let r = syscall6(318, bufaddr(rb), 8, 0, 0, 0, 0);
    if r != 8 {
        return 0;
    }
    return load64(bufaddr(rb));
}
fn main() -> u64 { return rnd() & 0; }
@legacy;
