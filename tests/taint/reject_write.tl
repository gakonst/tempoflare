// tl0c: error 210 line 10.
// The length of a write from input.
@untrusted fn rd_len() -> u64 {
    return argc();
}

var t_out: [u8; 64];
@trusted("test: a write") fn t_put() -> u64 {
    let n = rd_len();
    return write(1, t_out, 0, n);
}

fn main() -> u64 {
    return t_put() & 1;
}
