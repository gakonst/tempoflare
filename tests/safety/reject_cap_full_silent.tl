// reject_cap_silent.tl with the table declared full: a full table must be
// reported to the caller (an answer of -32000 for the block, or eviction),
// so a silent drop from a function whose result can be ignored is refused.
// Expected: tl0c: error 74 line 15 (policy full: tc_add is not @must)
const TC_CAP = 2;
const CAP_FULL = 18446744073709551615;
var tc_hash: [u64; TC_CAP];
@capacity(TC_CAP, full) var tc_n: u64;

fn tc_add(h: u64) -> u64 {
    if tc_n == TC_CAP {
        return 0;
    }
    tc_hash[tc_n] = h;
    tc_n = tc_n + 1; // <- error
    return 0;
}

fn main() -> u64 {
    tc_add(1);
    return tc_n;
}

@legacy;
