// HMAC-SHA256 / HKDF-SHA256 on the committed vectors: RFC 4231 cases 1-7,
// RFC 5869 A.1-A.3 and 200 frozen random rounds checked by cryptography
// (tests/crypto/hmac/frozen/random.txt.gz). drivers/hmac.tl checks each line and exits 1 on a mismatch. Run by
// scripts/test.sh.

var thm_f0: [u8; 64] = "tests/crypto/hmac/published.txt";
var thm_f1: [u8; 64] = "tests/crypto/hmac/frozen/random.txt.gz";
var thm_lab: [u8; CI_STR] = "hmac";

fn thm_one(path: u64) -> u64 {
    let pid = ci_spawn(ci_open(path));
    if pid == 0 {
        exit(hmac_drv_main());
    }
    ci_join(pid);
    return ci_self(bufaddr(thm_lab), ci_lastnum(2), ci_lastnum(4));
}

fn main() -> u64 {
    thm_one(bufaddr(thm_f0));
    thm_one(bufaddr(thm_f1));
    return ci_done(bufaddr(thm_lab));
}
