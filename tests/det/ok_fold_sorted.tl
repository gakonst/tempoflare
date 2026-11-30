// The same append followed by a sort on the values (@sorts): the list no
// longer depends on the layout.
@deterministic;
const N = 64;
var k: u64;
@keyed(k) var tab: [u64; N];
var out: [u64; N];
@keyed(k) fn home(x: u64) -> u64 { return wmul(x ^ k, 0x9e3779b97f4a7c15) >> 58; }
@sorts fn sort_out(n: u64) -> u64 {
    let i = 1;
    while i < n && i < N fuel N {
        let j = i;
        while j > 0 && j < N && out[j - 1] > out[j] fuel N {
            let x = out[j];
            out[j] = out[j - 1];
            out[j - 1] = x;
            j = j - 1;
        }
        i = i + 1;
    }
    return 0;
}
@commutative fn list() -> u64 {
    let i = 0;
    let n = 0;
    while i < N fuel N {
        if tab[i] != 0 && n < N { out[n] = tab[i]; n = n + 1; }
        i = i + 1;
    }
    sort_out(n);
    return n;
}
fn main() -> u64 { tab[home(3)] = 3; tab[home(9)] = 9; return list() - 2; }
@legacy;
