// tl0c: error 119 line 20. 119 in a program that declares no unit: the
// shape of reject_fuel_range.tl (a counter declared to reach 64 walked
// with fuel 16) with no unit line, as in the test drivers, which used to
// skip the units pass, so their trap-as-limit loops went unseen.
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
