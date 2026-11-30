// @ensures on an array element: a call after the store may write the
// array (clear has no @modifies, and stores it).
// Expected: tl0c: error 130 line 17: @ensures(nonce [ i ]  == n) not proven at this return
var nonce: [u64; 16];

fn clear(i: u64) -> u64 {
    if i < 16 {
        nonce[i] = 0;
    }
    return 0;
}

@pre(i < 16) @ensures(nonce[i] == n)
fn set_nonce(i: u64, n: u64) -> u64 {
    nonce[i] = n;
    clear(i);
    return 0;
}

fn main() -> u64 {
    return set_nonce(1, 2);
}
