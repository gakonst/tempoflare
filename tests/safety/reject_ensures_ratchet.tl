// @ensures on a max ratchet: the guard is the wrong way round, so the
// store may lower g and g >= old(g) fails.
// Expected: tl0c: error 130 line 11: @ensures(mx >= old(mx)) not proven at this return
var mx: u64;

@ensures(mx >= old(mx))
fn upd(v: u64) -> u64 {
    if v < mx {
        mx = v;
    }
    return 0;
}

fn main() -> u64 {
    mx = syscall6(39, 0, 0, 0, 0, 0, 0);
    return upd(syscall6(39, 1, 0, 0, 0, 0, 0));
}
