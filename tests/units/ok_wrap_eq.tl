// Fixed shape of reject_wrap_eq.tl (1812e072): the narrowed close number
// is one filter beside the listed bit, which decides; a mask compared with
// a literal (alignment) and a narrowed disequality that resets are sound
// alone. Runs: exit 0.
unit Close;
unit Close8 = Close & 255;
const H_HL = 1099511627776;
var cur: Close;
fn heat(h: u64) -> u64 {
    let ep: Close8 = (h >> 24) & 255;
    let cnt = (h >> 32) & 255;
    let c = cur & 255;
    if ep != c {
        cnt = 0;
    }
    if ep == c && (cnt < 2 || (h & H_HL) != 0) {
        return cnt + 1;
    }
    let lo = cur % 8;
    if lo == 0 {
        return 1;
    }
    let same = !(ep == c);
    return same - same;
}
fn main() -> u64 {
    cur = 256;
    return heat(0) - 1;
}
@legacy;
