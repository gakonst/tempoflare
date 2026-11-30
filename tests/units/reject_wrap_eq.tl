// tl0c: error 147 line 17. store/r3.tl r3_heat before 1812e072: a hot
// leaf's count went on when the leaf header's 8-bit close number (bits
// 24..31) equalled the current close's low 8 bits, so a leaf last written
// 256 closes ago looked written in this close. An equality of two narrowed
// values says the low bits agree, not that the closes do: alone it decides
// nothing (147).
unit Close;
unit Close8 = Close & 255;
var cur: Close;
fn heat(h: u64) -> u64 {
    let ep: Close8 = (h >> 24) & 255;
    let cnt = (h >> 32) & 255;
    let c = cur & 255;
    if cnt == 255 {
        return 0;
    }
    if ep == c {
        return cnt + 1;
    }
    return 1;
}
fn main() -> u64 {
    cur = 256;
    return heat(0);
}
@legacy;
