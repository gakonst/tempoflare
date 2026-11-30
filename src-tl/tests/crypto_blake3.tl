// BLAKE3 on the committed vectors: the official test_vectors.json (every
// input length, hash / keyed_hash / derive_key, extended and 32-byte
// output) and 80 frozen random lines checked by the
// blake3 package (tests/crypto/blake3/frozen/random.txt.gz). drivers/blake3.tl checks each line and exits 1 on a mismatch.
// Run by scripts/test.sh.

var tb3_f0: [u8; 64] = "tests/crypto/blake3/official.txt";
var tb3_f1: [u8; 64] = "tests/crypto/blake3/frozen/random.txt.gz";
var tb3_lab: [u8; CI_STR] = "blake3";

fn tb3_one(path: u64) -> u64 {
    let pid = ci_spawn(ci_open(path));
    if pid == 0 {
        exit(blake3_drv_main());
    }
    ci_join(pid);
    return ci_self(bufaddr(tb3_lab), ci_lastnum(2), ci_lastnum(4));
}

fn main() -> u64 {
    tb3_one(bufaddr(tb3_f0));
    tb3_one(bufaddr(tb3_f1));
    return ci_done(bufaddr(tb3_lab));
}
