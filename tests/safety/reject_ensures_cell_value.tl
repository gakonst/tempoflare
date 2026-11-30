// @ensures on an array element: set_nonce promises the element it was
// given, and stores one more.
// Expected: tl0c: error 130 line 12: @ensures(nonce [ i ]  == n) not proven at this return
var nonce: [u64; 16];

@pre(i < 16) @ensures(nonce[i] == n)
fn set_nonce(i: u64, n: u64) -> u64 {
    if n >= 1000000 {
        exit(3);
    }
    nonce[i] = n + 1;
    return 0;
}

fn main() -> u64 {
    return set_nonce(1, 2);
}
