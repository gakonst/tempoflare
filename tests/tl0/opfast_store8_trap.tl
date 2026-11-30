// expect: trap
var buf: [u8; 16];
fn main() -> u64 { let p = bufaddr(buf); let v = 256; store8(p, v); return 0; }
@legacy;
