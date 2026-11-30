// SHA-512 on the frozen vectors (tests/crypto/sha512/frozen: FIPS
// 180-4 examples, every length 0..260, boundaries, random lengths): drivers/sha512.tl's checks (one-shot and
// streamed in 1/7/64/65-byte pieces agree) and its output against hashlib.
// Run by scripts/test.sh; exit 1 on mismatch.

var t5_in: [u8; 64] = "tests/crypto/sha512/frozen/msgs.txt.gz";
var t5_exp: [u8; 64] = "tests/crypto/sha512/frozen/expected.txt";
var t5_lab: [u8; CI_STR] = "sha512";

fn main() -> u64 {
    let pid = ci_spawn(ci_open(bufaddr(t5_in)));
    if pid == 0 {
        exit(sha512_drv_main());
    }
    ci_join(pid);
    ci_expect(bufaddr(t5_lab), bufaddr(t5_exp), 0, 0);
    return ci_done(bufaddr(t5_lab));
}
