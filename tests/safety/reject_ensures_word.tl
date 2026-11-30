// @ensures with u64at(p, K): one path leaves the tag unmasked.
// Expected: tl0c: error 130 line 14: @ensures(u64at(out, 0) <= 7) not proven at this return
var mem: [u8; 8];

@span(out, 8)
@modifies(out)
@ensures(u64at(out, 0) <= 7)
fn put_tag(out: u64, v: u64) -> u64 {
    if v < 100 {
        store64(out, v & 7);
        return 0;
    }
    store64(out, v);
    return 1;
}

fn main() -> u64 {
    return put_tag(bufaddr(mem), 3);
}
