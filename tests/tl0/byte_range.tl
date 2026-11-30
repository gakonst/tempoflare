// expect: trap
var a: [u8; 4]; fn main() -> u64 { a[0] = 256; return 0; }
@legacy;
