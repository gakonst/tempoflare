// gen0 unit test driver (tests/gen0/run.sh): runs tests/gen0/input_word.tl's
// module (prefix tlw) over the stub node. The host sets each plain input
// before the call: an address input is its 20 bytes and a bytes32 input its
// 32, read whole, so a value that differs only above its low 8 bytes does
// not match; a u64 input is a u64.

fn t_bytes(n: u64, top: u64, low: u64) -> u64 {
    let p = arena_alloc(32);
    hd_zero(p, 32);
    store8(p, top);
    store8(p + n - 1, low);
    return p;
}

fn t_verdict(sender: u64, t: u64, n: u64) -> u64 {
    tlw_do_check(sender, 5, t, n);
    let d = arena_alloc(32);
    tlw_get(d, tlw_S_verdict, 0, 0);
    return load64(d);
}

fn main() -> u64 {
    w_init();
    hd_copy(bufaddr(tlw_in_owner_of), t_bytes(20, 0xaa, 0x07), 20);
    hd_copy(bufaddr(tlw_in_tag_of), t_bytes(32, 0xbb, 0x09), 32);
    tlw_in_limit_of = 10;
    // all of each word matches
    t_want(1, t_verdict(t_bytes(20, 0xaa, 0x07), t_bytes(32, 0xbb, 0x09), 10), 1);
    // the same low 8 bytes, another high byte: no match
    t_want(2, t_verdict(t_bytes(20, 0xab, 0x07), t_bytes(32, 0xbb, 0x09), 10), 0);
    t_want(3, t_verdict(t_bytes(20, 0xaa, 0x07), t_bytes(32, 0xbc, 0x09), 10), 0);
    t_want(4, t_verdict(t_bytes(20, 0xaa, 0x07), t_bytes(32, 0xbb, 0x09), 11), 0);
    // the host's new values are read on the next call
    hd_copy(bufaddr(tlw_in_owner_of), t_bytes(20, 0xab, 0x07), 20);
    t_want(5, t_verdict(t_bytes(20, 0xab, 0x07), t_bytes(32, 0xbb, 0x09), 3), 1);
    t_want(6, t_verdict(t_bytes(20, 0xaa, 0x07), t_bytes(32, 0xbb, 0x09), 3), 0);
    exit(t_fail);
    return t_fail;
}
