// tl0c: error 211 line 12.
// Counted by two conjuncts, a tainted count and a large constant: the
// constant only caps the count at 2^40, which the input still reaches.
@untrusted fn rd_len() -> u64 {
    return argc();
}

fn main() -> u64 {
    let n = rd_len();
    let s = 0;
    let i = 0;
    while i < n && i < 1099511627776 fuel 1099511627776 {
        s = s ^ i;
        i = i + 1;
    }
    return s & 0;
}
