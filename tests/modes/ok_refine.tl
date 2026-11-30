// Runs: exit 0
// Refinements: an argument for an Idx is proven below 8 at every call (a
// guard, a constant, a parameter of the same type), assumed in get, whose
// code starts i with the bound, so tab[i] has no bounds check.
type Idx = u64 where self < 8;
type Mid = u64 where self >= 2 && self <= 5;
var tab: [u64; 8];

// tab[i] needs no bounds check: every caller proved i < 8.
fn get(i: Idx) -> u64 {
    return tab[i];
}

fn mid(m: Mid) -> u64 {
    return tab[m] + m;
}

fn walk(i: Idx) -> u64 {
    return get(i) + 1;
}

fn main() -> u64 {
    tab[3] = 4;
    let k = tab[3];
    let s = 0;
    if k < 8 {
        s = get(k);
    }
    if s != 0 || get(3) != 4 || walk(3) != 5 || mid(3) != 7 {
        return 1;
    }
    return 0;
}
@legacy;
