// old(u64at(p, K)): ok_ensures_word_old without the unchanged-word
// conjunct, so bump's store forgets the word run stored at b.
// Expected: tl0c: error 65 line 19
var mem: [u8; 16];
var tab: [u64; 8];

@span(p, 16)
@modifies(p)
@ensures(u64at(p, 8) <= 7)
fn bump(p: u64) -> u64 {
    store64(p + 8, load64(p + 8) & 7);
    return 0;
}

fn run() -> u64 {
    let b = bufaddr(mem);
    store64(b, 3);
    bump(b);
    tab[load64(b)] = 1;
    tab[load64(b + 8)] = 2;
    return load64(b);
}

fn main() -> u64 {
    return run();
}
