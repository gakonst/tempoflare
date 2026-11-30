// A count checked against a @capacity counter's bound before a loop with
// a large fuel: the counter is at most T_CAP, so the count is too.
// Runs: exit 0
@untrusted fn rd_len() -> u64 {
    return argc();
}

const T_CAP = 64;
@capacity(T_CAP, fatal) var t_n: u64;

fn main() -> u64 {
    t_n = 3;
    let n = rd_len();
    if n > t_n {
        return 0;
    }
    let s = 0;
    let i = 0;
    while i < n fuel 18446744073709551615 {
        s = s ^ i;
        i = i + 1;
    }
    if s > 1048576 {
        return 1;
    }
    return 0;
}
