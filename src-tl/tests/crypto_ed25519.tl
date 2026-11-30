// Ed25519 on the frozen vectors (tests/crypto/ed25519/frozen): RFC
// 8032 7.1 keys and signatures, every Wycheproof
// and 'Taming the many EdDSAs' cases with commonware's (ed25519-consensus,
// ZIP215) verdicts, edge encodings, random sign/verify against
// 'cryptography', and commonware's namespaced payloads; drivers/ed25519.tl
// also checks every signature it makes verifies. Run by scripts/test.sh;
// exit 1 on mismatch.

var te_in: [u8; 64] = "tests/crypto/ed25519/frozen/in.txt.gz";
var te_exp: [u8; 64] = "tests/crypto/ed25519/frozen/expected.txt";
var te_lab: [u8; CI_STR] = "ed25519";

fn main() -> u64 {
    let pid = ci_spawn(ci_open(bufaddr(te_in)));
    if pid == 0 {
        exit(ed25519_drv_main());
    }
    ci_join(pid);
    ci_expect(bufaddr(te_lab), bufaddr(te_exp), 0, 0);
    return ci_done(bufaddr(te_lab));
}
