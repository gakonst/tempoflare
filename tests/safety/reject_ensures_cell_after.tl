// @ensures on an array element: a later store at an index not proven
// the same may overwrite it.
// Expected: tl0c: error 130 line 10: @ensures(nonce [ i ]  == n) not proven at this return
var nonce: [u64; 16];

@pre(i < 16 && j < 16) @ensures(nonce[i] == n)
fn set_two(i: u64, j: u64, n: u64) -> u64 {
    nonce[i] = n;
    nonce[j] = 0;
    return 0;
}

fn main() -> u64 {
    return set_two(1, 2, 3);
}
