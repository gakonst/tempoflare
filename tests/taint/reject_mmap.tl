// tl0c: error 210 line 9.
// The length of an mmap syscall from input.
@untrusted fn rd_len() -> u64 {
    return argc();
}

@trusted("test: a mapping") fn t_map() -> u64 {
    let n = rd_len();
    return syscall6(9, 0, n, 3, 34, 18446744073709551615, 0);
}

fn main() -> u64 {
    return t_map() & 1;
}
