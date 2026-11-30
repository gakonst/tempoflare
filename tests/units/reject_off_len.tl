// tl0c: error 112 line 14. A byte offset and a length are different units
// ("unit Off + Len;"): the arguments of a copy given in the wrong order.
unit Len;
unit Off + Len;
var buf: [u8; 64];
fn take(off: Off, n: Len) -> u64 {
    let o: u64 = off;
    let m: u64 = n;
    return load8(bufaddr(buf) + o + m);
}
fn main() -> u64 {
    let off: Off = 8;
    let n: Len = 4;
    return take(n, off);
}
@legacy;
