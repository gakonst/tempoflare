// @modifies: taking a global array's address (an argument) lets raw
// stores reach it, so it must be listed.
// Expected: tl0c: error 131 line 13: @modifies of fill does not list tab, stored in fill
var tab: [u64; 4];
var n: u64;

fn zero(p: u64) -> u64 {
    return p;
}

@modifies(n)
fn fill() -> u64 {
    n = zero(bufaddr(tab));
    return 0;
}

fn main() -> u64 {
    return fill();
}
