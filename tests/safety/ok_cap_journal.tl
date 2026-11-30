// The fix for reject_cap_journal.tl as the policy reads it: st_jrec is
// @must and answers CAP_FULL, and the block builder stops adding
// transactions to a block whose journal is full instead of halting.
// Runs: exit 4
const J_CAP = 4;
const CAP_FULL = 18446744073709551615;
var st_j: [u64; J_CAP];
@capacity(J_CAP, full) var st_jn: u64;

@must fn st_jrec(v: u64) -> u64 {
    if st_jn == J_CAP {
        return CAP_FULL;
    }
    st_j[st_jn] = v;
    st_jn = st_jn + 1;
    return 0;
}

fn main() -> u64 {
    let i = 0;
    while i < 6 fuel 6 {
        if st_jrec(i) == CAP_FULL {
            break;
        }
        i = i + 1;
    }
    return st_jn;
}

@legacy;
