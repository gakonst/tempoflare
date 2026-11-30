// @ensures on a max ratchet (tl0c/ensures.tl): "if v > g { g = v; }"
// stores g only where g <= v, so g >= old(g) holds after the if (the
// join keeps what held at the end of every branch).
var mx: u64;
var cur: u64;

@ensures(mx >= old(mx))
fn upd(v: u64) -> u64 {
    if v > mx {
        mx = v;
    }
    if cur > mx {
        mx = cur;
    }
    return 0;
}

fn main() -> u64 {
    mx = syscall6(39, 0, 0, 0, 0, 0, 0);
    cur = syscall6(39, 1, 0, 0, 0, 0, 0);
    return upd(syscall6(39, 2, 0, 0, 0, 0, 0));
}
