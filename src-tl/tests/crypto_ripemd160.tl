// RIPEMD-160 on the committed vectors: tests/crypto/ripemd160/published.txt and 150
// frozen random messages checked by hashlib and pycryptodome
// (tests/crypto/ripemd160/frozen/random.txt.gz). drivers/ripemd160.tl checks
// each line and exits 1 on a mismatch. Run by scripts/test.sh.

var trmd_f0: [u8; 64] = "tests/crypto/ripemd160/published.txt";
var trmd_f1: [u8; 64] = "tests/crypto/ripemd160/frozen/random.txt.gz";
var trmd_lab: [u8; CI_STR] = "ripemd160";

fn trmd_one(path: u64) -> u64 {
    let pid = ci_spawn(ci_open(path));
    if pid == 0 {
        exit(ripemd160_drv_main());
    }
    ci_join(pid);
    return ci_self(bufaddr(trmd_lab), ci_lastnum(2), ci_lastnum(4));
}

fn main() -> u64 {
    trmd_one(bufaddr(trmd_f0));
    trmd_one(bufaddr(trmd_f1));
    return ci_done(bufaddr(trmd_lab));
}
