// old(u64at(p, K)): one path writes the first word too.
// Expected: tl0c: error 130 line 13: @ensures(u64at(p, 0) == old(u64at(p, 0))) not proven at this return
var mem: [u8; 16];

@span(p, 16)
@modifies(p)
@ensures(u64at(p, 0) == old(u64at(p, 0)))
fn bump(p: u64, v: u64) -> u64 {
    store64(p + 8, v);
    if v > 5 {
        store64(p, v);
    }
    return 0;
}

fn main() -> u64 {
    return bump(bufaddr(mem), 3);
}
