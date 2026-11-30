// X25519 (RFC 7748) on the committed vectors: the RFC's 5.2 and 6.1 vectors
// (iterations 1 and 1,000), every Wycheproof x25519 test and 100 frozen
// random rounds checked by cryptography (tests/crypto/x25519/frozen). drivers/x25519.tl checks
// each line's expected value and exits 1 on a mismatch. Run by
// scripts/test.sh.

var tx2_f0: [u8; 64] = "tests/crypto/x25519/rfc7748.txt";
var tx2_f1: [u8; 64] = "tests/crypto/x25519/wycheproof.txt";
var tx2_f2: [u8; 64] = "tests/crypto/x25519/frozen/random.txt";
var tx2_lab: [u8; CI_STR] = "x25519";

fn tx2_one(path: u64) -> u64 {
    let pid = ci_spawn(ci_open(path));
    if pid == 0 {
        exit(x25519_drv_main());
    }
    ci_join(pid);
    return ci_self(bufaddr(tx2_lab), ci_lastnum(2), ci_lastnum(4));
}

fn main() -> u64 {
    tx2_one(bufaddr(tx2_f0));
    tx2_one(bufaddr(tx2_f1));
    tx2_one(bufaddr(tx2_f2));
    return ci_done(bufaddr(tx2_lab));
}
