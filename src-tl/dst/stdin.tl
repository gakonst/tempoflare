// main for the DST: the program on stdin (anything after a 0 byte, such as
// an old listing and code, is ignored: dst/native_g0.tl runs gen0's module);
// seeds from argv (see dst/main.tl's dst_main).

fn main() -> u64 {
    init_words();
    read_all();
    let total = len;
    let z1 = 0;
    while z1 < total && src[z1] != 0 fuel MAX_SRC {
        z1 = z1 + 1;
    }
    return dst_main(z1, z1, total, 0);
}
