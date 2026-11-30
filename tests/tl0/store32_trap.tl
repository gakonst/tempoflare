// expect: trap
// store32's value must be below 2^32: a wider one traps before the store.
var buf: [u8; 8];
fn wide(x: u64) -> u64 { return x << 32; }
fn main() -> u64 {
    store32(bufaddr(buf), wide(1));
    return 0;
}
@legacy;
