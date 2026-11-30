// WebAuthn verification on the frozen vectors (tests/crypto/webauthn/frozen:
// serde_json clientDataJSON rules, authenticatorData flags, random
// end-to-end signatures, real Tempo WebAuthn approvals). Each line carries
// its expected result; drivers/p256.tl checks it and exits 1 on a mismatch.
// Run by scripts/test.sh.

var tw_in: [u8; 64] = "tests/crypto/webauthn/frozen/vectors.txt";
var tw_lab: [u8; CI_STR] = "webauthn";

fn main() -> u64 {
    let pid = ci_spawn(ci_open(bufaddr(tw_in)));
    if pid == 0 {
        exit(p256_drv_main());
    }
    ci_join(pid);
    ci_self(bufaddr(tw_lab), ci_lastnum(2), ci_lastnum(4));
    return ci_done(bufaddr(tw_lab));
}
