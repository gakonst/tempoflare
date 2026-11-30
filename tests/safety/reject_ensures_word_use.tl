// @ensures with u64at(p, K): ok_ensures_word without put_tag's clause, so
// run knows nothing of the words the call left at b.
// Expected: tl0c: error 65 line 18
var mem: [u8; 16];
var tab: [u64; 16];

@span(out, 16)
@modifies(out)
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
