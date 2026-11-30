// tl0c: error 60 line 2.
@untrusted(len) fn rd_len() -> u64 {
    return argc();
}

fn main() -> u64 {
    return rd_len() & 1;
}
