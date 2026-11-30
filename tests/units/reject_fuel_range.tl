// tl0c: error 119 line 21. 48253325's shape: a counter declared to reach
// 64 (TL_PARX's workers) walked with the fuel of 16 (TL_PAR's PX_MAXW), so
// the loop traps at its 17th turn even in @legacy code (where 65 does not
// look); ok_fuel_range.tl takes the counter's own bound.
unit Worker;
const PX_MAXW = 16;
const PX_MAXK = 64;
@range(PX_MAXK) var nk: u64;
var pid: [u64; PX_MAXK];
var live: u64;
fn spawn(n: u64) -> u64 {
    if n > PX_MAXK {
        return 0;
    }
    nk = n;
    return n;
}
fn anydead() -> u64 {
    let w = 0;
    live = 0;
    while w < nk fuel PX_MAXW {
        if pid[w] == 0 {
            live = live + 1;
        }
        w = w + 1;
    }
    return live;
}
fn main() -> u64 {
    spawn(17);
    anydead();
    return 0;
}
@legacy;
