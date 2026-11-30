// A disjunction narrows only when every disjunct is "x == K" on the same
// local: with a second local, or a disjunct that is not an equality, the
// local keeps its interval and the index stays unproven.
// Expected: tl0c: error 65 line 10 (tab[i] unproven in @total f)
var tab: [u64; 4];
var g: u64;

@total fn f(i: u64, j: u64) -> u64 {
    if i == 1 || j == 2 {
        return tab[i];
    }
    if i == 1 || i < 9 {
        return tab[i];
    }
    return 0;
}

fn main() -> u64 {
    return f(g, g);
}
