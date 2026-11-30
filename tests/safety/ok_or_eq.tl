// A holding disjunction of equalities on one local, "x == K1 || x == K2"
// (each K one number or name), puts x in the join of the Ks: v - 27 under
// v == 27 || v == 28 cannot wrap, and a three-way one bounds an index.
// Runs: exit 7
const K = 3;
var tab: [u64; 4];

@total fn recid(v: u64) -> u64 {
    let r = v;
    if v == 27 || v == 28 {
        r = v - 27;
    }
    return r;
}

@total fn pick(i: u64) -> u64 {
    if i == 1 || i == K || i == 0 {
        return tab[i];
    }
    return 0;
}

fn main() -> u64 {
    tab[3] = 6;
    return (recid(28) & 1) | (pick(K) & 6);
}
