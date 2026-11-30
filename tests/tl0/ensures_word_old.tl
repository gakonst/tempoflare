// old(u64at(p, K)) (tl0c/ensures.tl): bump writes only the second word of
// its span and promises the first is unchanged, so run keeps the word it
// stored at b across the call although bump writes memory (deleting that
// conjunct is reject_ensures_word_old_use's 65).
// expect: exit 3
var mem: [u8; 16];
var tab: [u64; 8];

@span(p, 16)
@modifies(p)
@ensures(u64at(p, 0) == old(u64at(p, 0)) && u64at(p, 8) <= 7)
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
