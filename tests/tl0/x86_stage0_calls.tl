// expect: exit 5
// expect: stdout "h"
var buf: [u8; 16];
fn add(a: u64, b: u64) -> u64 {
    let c = a + b;
    return c;
}
fn main() -> u64 {
    buf[0] = 104;
    write(1, buf, 0, 1);
    return add(2, 3);
}
@legacy;
