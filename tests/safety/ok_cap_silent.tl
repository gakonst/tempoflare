// The fix for reject_cap_silent.tl: the table is declared full, tc_add is
// @must and reports CAP_FULL, and the capture marks the block untraceable
// (here: counts it) instead of losing it silently.
// Runs: exit 3
const TC_CAP = 2;
const CAP_FULL = 18446744073709551615;
var tc_hash: [u64; TC_CAP];
@capacity(TC_CAP, full) var tc_n: u64;
var tc_lost: u64;

@must fn tc_add(h: u64) -> u64 {
    if tc_n == TC_CAP {
        return CAP_FULL;
    }
    tc_hash[tc_n] = h;
    tc_n = tc_n + 1;
    return 0;
}

fn main() -> u64 {
    let i = 1;
    while i < 4 fuel 3 {
        if tc_add(i) == CAP_FULL {
            tc_lost = tc_lost + i;
        }
        i = i + 1;
    }
    return tc_lost;
}

@legacy;
