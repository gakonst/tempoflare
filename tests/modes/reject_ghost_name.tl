// tl0c: error 190 line 3.
// @ghost naming no parameter: 190.
@ghost(nope) fn f(n: u64) -> u64 {
    return n;
}

fn main() -> u64 {
    return 0;
}
@legacy;
