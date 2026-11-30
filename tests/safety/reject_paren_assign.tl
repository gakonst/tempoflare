// A parenthesized name as an assignment target: the checker would not see
// (i) = 100000 and would keep i = 1 for the index.
// Expected: tl0c: error 36 line 9
var a: [u64; 4];

@total fn f(n: u64) -> u64 {
    let i = 1;
    if n > 5 {
        (i) = 100000;
    }
    return a[i];
}

fn main() -> u64 {
    return f(9) & 1;
}
