// A counter whose entry + fuel * step would pass the top gets no cap (it
// could wrap), so its own step's overflow stays unproven.
// Expected: tl0c: error 65 line 12
const N = 8;
const BIG = 18446744073709551610;
var fk: [u64; N];
@total fn count() -> u64 {
    let i = 0;
    let c = BIG;
    while i < N fuel N {
        if fk[i] != 0 {
            c = c + 1;
        }
        i = i + 1;
    }
    return c;
}
fn main() -> u64 {
    return count();
}
