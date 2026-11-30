// tl0c: error 211 line 13.
// A count read from input bounds a loop whose fuel is far above 2^32: the
// loop's trip count is the count's range (proven within the fuel, so no
// trap site is open), and the count was never checked.
@untrusted fn rd_len() -> u64 {
    return argc();
}

fn main() -> u64 {
    let n = rd_len();
    let s = 0;
    let i = 0;
    while i < n fuel 18446744073709551615 {
        s = s ^ i;
        i = i + 1;
    }
    return s & 1;
}
