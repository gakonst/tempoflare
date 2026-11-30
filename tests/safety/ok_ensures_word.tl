// @ensures with u64at(p, K) (tl0c/ensures.tl): put_tag promises the words
// it leaves in its span out, and run indexes tab with them after the call
// (deleting the clause is reject_ensures_word_use's 65).
// Runs: exit 2
var mem: [u8; 16];
var tab: [u64; 16];

@span(out, 16)
@modifies(out)
@ensures(u64at(out, 0) <= 7 && u64at(out, 8) < 16 && result == 0)
fn put_tag(out: u64, v: u64, n: u64) -> u64 {
    store64(out, v & 7);
    store64(out + 8, n & 15);
    return 0;
}

fn run(v: u64) -> u64 {
    let b = bufaddr(mem);
    put_tag(b, v, 5);
    tab[load64(b)] = 1;
    tab[load64(b + 8)] = 2;
    return tab[5];
}

fn main() -> u64 {
    return run(13);
}
