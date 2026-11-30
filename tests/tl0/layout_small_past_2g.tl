// expect: error tl0c: error 45 line 6: more bytes of small globals
// Small globals (at most 1 MiB) must end below 2 GiB less 64 KiB, where tl0c
// reaches them with a [disp32] operand. Initialized globals come first
// whatever their size, so a 2 GiB one pushes the small zeroed x past it.
var big: [u8; 2147483648] = "x";
var x: u64;
fn main() -> u64 {
    x = 1;
    return x + big[0];
}
