// expect: exit 17
const N = 4;
struct P {
    x: u64,
    y: u8,
}
var p: P;
var arr: [u64; N];
var buf: [u8; 8];
fn main() -> u64 {
    let i = 0;
    while i < N fuel 10 {
        arr[i] = i * 3;
        i = i + 1;
    }
    if !(i == 4) {
        exit(9);
    } else {
        p.y = 7;
    }
    read(0, buf, 0, 1);
    if (i >= 1) && (p.y != 0) {
        return ((arr[3] / 2) % 5) + ((p.y << 1) - (arr[1] >> 1));
    }
    return (p.x | (buf[0] & 1)) ^ 2;
}
@legacy;
