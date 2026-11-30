// @ensures on an array element: the value goes to another index.
// Expected: tl0c: error 130 line 8: @ensures(nonce [ i ]  == n) not proven at this return
var nonce: [u64; 16];

@pre(i < 16 && j < 16) @ensures(nonce[i] == n)
fn set_nonce(i: u64, j: u64, n: u64) -> u64 {
    nonce[j] = n;
    return 0;
}

fn main() -> u64 {
    return set_nonce(1, 2, 3);
}
