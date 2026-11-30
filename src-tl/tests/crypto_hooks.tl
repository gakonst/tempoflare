// Node hook secp256k1_recover (low-s enforced) on the frozen vectors
// (tests/crypto/hooks/frozen): valid, high-s twins rejected, bad parity,
// bad r, against coincurve. Run by scripts/test.sh; exit 1 on mismatch.

var th_in: [u8; 64] = "tests/crypto/hooks/frozen/vectors.txt";
var th_exp: [u8; 64] = "tests/crypto/hooks/frozen/expected.txt";
var th_lab: [u8; CI_STR] = "hooks secp256k1_recover";

fn main() -> u64 {
    let pid = ci_spawn(ci_open(bufaddr(th_in)));
    if pid == 0 {
        exit(hooks_drv_main());
    }
    ci_join(pid);
    ci_expect(bufaddr(th_lab), bufaddr(th_exp), 0, 0);
    return ci_done(bufaddr(th_lab));
}
