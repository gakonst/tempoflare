// tl0c: error 210 line 28.
// A global's taint reaches a function the summaries saw before the
// global's writer: t_get, called first, returns t_g, which t_set (seen
// after it) assigns from input, so the summaries run again until nothing
// changes and t_get's result is tainted.
@untrusted fn rd_len() -> u64 {
    return argc();
}

@trusted("test: the arena") fn t_alloc(n: u64) -> u64 {
    return arena_alloc(n);
}

var t_g: u64;

fn t_get() -> u64 {
    return t_g;
}

fn t_set() -> u64 {
    t_g = rd_len();
    return 0;
}

fn main() -> u64 {
    let n = t_get();
    t_set();
    let p = t_alloc(n);
    return p & 1;
}
