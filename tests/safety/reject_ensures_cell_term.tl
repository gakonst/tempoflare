// @ensures on an array element: the index must be a parameter, a number
// or a const, not an expression.
// Expected: tl0c: error 134 line 6: @ensures g[x] needs an array global g of integers and x a parameter, a number or a const
var nonce: [u64; 16];

@pre(i < 15) @ensures(nonce[i + 1] == n)
fn set_next(i: u64, n: u64) -> u64 {
    nonce[i + 1] = n;
    return 0;
}

fn main() -> u64 {
    return set_next(1, 2);
}
