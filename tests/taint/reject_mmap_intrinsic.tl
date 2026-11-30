// tl0c: error 210 line 9.
// The size of the mmap intrinsic from input.
@untrusted fn rd_len() -> u64 {
    return argc();
}

@trusted("test: a mapping") fn t_map() -> u64 {
    let n = rd_len();
    return mmap(n);
}

fn main() -> u64 {
    return t_map() & 1;
}
