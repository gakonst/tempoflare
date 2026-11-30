// expect: exit 116
var s: [u8; 8] = "a\t\r\0\\\'\""; fn main() -> u64 { return 0xff + 'z' + '\n' + 1_000 + s[1]; }
@legacy;
