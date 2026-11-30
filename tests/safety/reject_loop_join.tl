// The loop join keeps what the body's end reaches: j is i + 1 there, so
// on the last pass fk[j] reads one past the table and stays unproven.
// Expected: tl0c: error 65 line 13
const N = 16;
var fk: [u64; N];
@total fn walk() -> u64 {
    let i = 0;
    let j = 0;
    let s = 0;
    while i < N fuel N {
        j = i + 1;
        i = i + 1;
        s = s ^ fk[j];
    }
    return s;
}
fn main() -> u64 {
    return walk();
}
