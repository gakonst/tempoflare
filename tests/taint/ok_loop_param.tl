// A long wait counted by its own step in a function called with a value
// from input: the count names no parameter, so t_wait has no sink
// parameter and the call passes.
// Runs: exit 0
@untrusted fn rd_len() -> u64 {
    return argc();
}

var t_head: u64;

fn t_wait(n: u64) -> u64 {
    let s = 0;
    while s < 1099511627776 && wadd(t_head, n) > 4096 fuel 1099511627776 {
        t_head = 0;
        s = s + 1;
    }
    return 0;
}

fn main() -> u64 {
    return t_wait(rd_len());
}
