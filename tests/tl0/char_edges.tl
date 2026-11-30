// expect: exit 140
fn main() -> u64 { return '\'' + '\\' + '"' + '\0' + 0x_F_f + 1_000; }
@legacy;
