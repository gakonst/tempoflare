// Only what a value derives from taints it: t_work's allocation is sized
// by a local that does not come from its parameter, so its parameter is no
// sink parameter and a tainted argument passes; k, compared with a tainted
// n, takes nothing from it.
// Runs: exit 0
@untrusted fn rd_len() -> u64 {
    return argc();
}

@trusted("test: the arena") fn t_alloc(n: u64) -> u64 {
    return arena_alloc(n);
}

fn t_work(a: u64) -> u64 {
    let k = argc();
    if t_alloc(k) == 0 {
        return 1;
    }
    return a & 0;
}

fn main() -> u64 {
    let n = rd_len();
    let k = argc();
    if k < n {
        k = k | 1;
    }
    if t_alloc(k) == 0 {
        return 1;
    }
    return t_work(n);
}
