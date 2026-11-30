// A wait loop counted by its own step: its tainted conjunct (has the ring
// room for the n bytes yet) can only end it sooner, so its trip count is
// the step's bound, not the input's, however large.
// Runs: exit 0
@untrusted fn rd_len() -> u64 {
    return argc();
}

var t_head: u64;

fn main() -> u64 {
    let n = rd_len();
    if n > 4096 {
        return 0;
    }
    let s = 0;
    while s < 1099511627776 && wadd(t_head, n) > 4096 fuel 1099511627776 {
        t_head = 0;
        s = s + 1;
    }
    return 0;
}
