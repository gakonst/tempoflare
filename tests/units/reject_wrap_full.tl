// tl0c: error 111 line 9. A narrowed close number (the low 8 bits) compared
// with a full one: they are different units.
unit Close;
unit Close8 = Close & 255;
var cur: Close;
fn listed(h: u64) -> u64 {
    let ep: Close8 = (h >> 24) & 255;
    let c = cur;
    return ep == c;
}
fn main() -> u64 {
    return listed(0);
}
@legacy;
