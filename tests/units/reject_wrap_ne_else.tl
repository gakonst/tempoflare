// tl0c: error 147 line 10. The same rule as reject_wrap_eq.tl written the
// other way round: the else of a narrowed disequality runs on the
// equality of the low bits alone.
unit Close;
unit Close8 = Close & 255;
var cur: Close;
fn heat(h: u64) -> u64 {
    let ep: Close8 = (h >> 24) & 255;
    let c = cur & 255;
    if ep != c {
        return 1;
    } else {
        return 2;
    }
}
fn main() -> u64 {
    return heat(0);
}
@legacy;
