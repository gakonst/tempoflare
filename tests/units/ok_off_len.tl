// Offsets and lengths: Off + Len and Off - Len are Off, Off - Off and
// Len - Off are Len, and an offset compares with a length (a bound).
// Runs: exit 0.
unit Len;
unit Off + Len;
var buf: [u8; 64];
fn take(off: Off, n: Len) -> u64 {
    if off + n > 64 {
        return 1;
    }
    let o: u64 = off;
    return load8(bufaddr(buf) + o);
}
fn main() -> u64 {
    let off: Off = 8;
    let n: Len = 4;
    let end = off + n;
    let back = end - n;
    let width = end - off;
    let total: Len = 64;
    let rest = total - end;
    if off >= total {
        return 1;
    }
    return take(back, width) + take(end, rest - 52);
}
@legacy;
