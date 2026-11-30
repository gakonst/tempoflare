// tl0c: error 198 line 14.
// One past a refinement's bound (i < 8 does not hold for 8): 198.
type Idx = u64 where self < 8;
var tab: [u64; 8];

fn get(i: Idx) -> u64 {
    return tab[i];
}

fn main() -> u64 {
    if get(7) != 0 {
        return 1;
    }
    return get(8);
}
@legacy;
