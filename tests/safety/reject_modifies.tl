// @modifies: outer lists only a, but inner, which it calls, stores b.
// Expected: tl0c: error 131 line 7: @modifies of outer does not list b, stored in inner
var a: u64;
var b: u64;

fn inner() -> u64 {
    b = 1;
    return 0;
}

@modifies(a)
fn outer() -> u64 {
    a = 1;
    return inner();
}

fn main() -> u64 {
    return outer();
}
