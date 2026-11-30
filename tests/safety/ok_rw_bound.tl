// read and write of a global byte buffer prove their site when off + len
// stays within the buffer's bytes: by the bounds of off and len, or as
// x - off for an x at most the buffer's size (sf_rw_ok). check0 reports
// unproven 0; main (before) counted each of these sites unproven.
// Runs: exit 0.
var rwbuf: [u8; 64];
var rwk: u64;
fn main() -> u64 {
    let k = rwk % 32;
    write(1, rwbuf, k, 32);
    let x = 48 + k % 16;
    write(1, rwbuf, k, x - k);
    return 0;
}
@legacy;
