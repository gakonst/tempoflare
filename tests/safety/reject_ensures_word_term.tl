// @ensures with u64at(p, K): p must be a @span parameter.
// Expected: tl0c: error 134 line 5: @ensures u64at(p, K) needs a @span parameter p and a number or const K
var mem: [u8; 8];

@ensures(u64at(out, 0) <= 7)
fn put_tag(out: u64, v: u64) -> u64 {
    return 0;
}

fn main() -> u64 {
    return put_tag(bufaddr(mem), 3);
}
