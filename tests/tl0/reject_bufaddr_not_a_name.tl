// expect: reject
var a: [u8; 2]; fn main() -> u64 { return bufaddr(a[0]); }
@legacy;
