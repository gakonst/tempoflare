// @range: a read syscall fills a ranged buffer with anything.
// Expected: tl0c: error 71 line 5
@range(9) var digits: [u8; 16];
fn main() -> u64 {
    return read(0, digits, 0, 16);
}
@legacy;
