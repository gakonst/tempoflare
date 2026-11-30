// Fixed shape of reject_fuel_range.tl: the walk over a counter declared
// up to PX_MAXK takes PX_MAXK fuel (or a conjunct w < K with K within the
// fuel ends it first). Runs: exit 0.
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
    while w < nk fuel PX_MAXK {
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
