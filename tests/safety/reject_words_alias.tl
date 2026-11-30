// Word facts (tl0c/ensures.tl): a store through another base may alias
// b, so the word stored at b is no longer known.
// Expected: tl0c: error 65 line 16
var mem: [u8; 16];
var tab: [u64; 8];

@modifies()
fn nop() -> u64 {
    return 0;
}

fn run(c: u64) -> u64 {
    let b = bufaddr(mem);
    store64(b, 3);
    store64(c, 9);
    tab[load64(b)] = 1;
    return nop();
}

fn main() -> u64 {
    return run(bufaddr(mem));
}
