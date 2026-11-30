// Word facts (tl0c/ensures.tl): a store in a branch, joined back, leaves
// the word unknown after the if.
// Expected: tl0c: error 65 line 18
var mem: [u8; 16];
var tab: [u64; 8];

@modifies()
fn nop() -> u64 {
    return 0;
}

fn run(c: u64) -> u64 {
    let b = bufaddr(mem);
    store64(b, 3);
    if c == 1 {
        store64(b, 9);
    }
    tab[load64(b)] = 1;
    return nop();
}

fn main() -> u64 {
    return run(1);
}
