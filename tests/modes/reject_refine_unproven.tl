// tl0c: error 198 line 15.
// An argument for an Idx that nothing bounds (in a @legacy file too: the
// code generator relies on it): 198.
type Idx = u64 where self < 8;
type Mid = u64 where self >= 2 && self <= 5;
var tab: [u64; 8];

// tab[i] needs no bounds check: every caller proved i < 8.
fn get(i: Idx) -> u64 {
    return tab[i];
}

fn main() -> u64 {
    let k = tab[1];
    return get(k);
}
@legacy;
