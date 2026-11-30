// The same table pick, but the factors may reach 2^41: mulhi(a, b) can be
// 2^18 - 1, past the 65536-entry table, so the index is unproven.
// Expected: tl0c: error 65 line 6
var tab: [u64; 65536];
@total @pre(a < 2199023255552 && b < 2199023255552) fn pick(a: u64, b: u64) -> u64 {
    return tab[mulhi(a, b)];
}
fn main() -> u64 {
    return pick(4294967296, 4294967296);
}
@legacy;
