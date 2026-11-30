// tl0c: error 211 line 11.
// A count from input stepped down to zero: its value on entry sets the
// trip count.
@untrusted fn rd_len() -> u64 {
    return argc();
}

fn main() -> u64 {
    let k = rd_len();
    let s = 0;
    while 0 < k fuel 18446744073709551615 {
        s = s ^ k;
        k = k - 1;
    }
    return s & 0;
}
