// A @span pair's length is bounded by bytes that exist (every call proves
// them mapped), so a walk over them is not a sink: t_sum's n is no sink
// parameter, and a tainted length the caller proves inside its buffer
// passes.
// Runs: exit 0
@untrusted fn rd_len() -> u64 {
    return argc();
}

var t_buf: [u8; 64];

@span(p, n) fn t_sum(p: u64, n: u64) -> u64 {
    let s = 0;
    let i = 0;
    while i < n fuel 1099511627776 {
        s = s ^ load8(p + i);
        i = i + 1;
    }
    return s;
}

fn main() -> u64 {
    let n = rd_len();
    if n > 64 {
        return 1;
    }
    if t_sum(bufaddr(t_buf), n) > 255 {
        return 1;
    }
    return 0;
}
