// expect: exit 0
// expect: stdout "hello, world\n"
var msg: [u8; 13] = "hello, world\n";
fn main() -> u64 { write(1, msg, 0, 13); return 0; }
@legacy;
