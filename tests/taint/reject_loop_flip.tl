// tl0c: error 211 line 11.
// The counted conjunct written the other way round (n > i).
@untrusted fn rd_len() -> u64 {
    return argc();
}

fn main() -> u64 {
    let n = rd_len();
    let s = 0;
    let i = 0;
    while n > i fuel 18446744073709551615 {
        s = s ^ i;
        i = i + 1;
    }
    return s & 0;
}
