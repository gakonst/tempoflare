// SHA-256 on the frozen vectors (tests/crypto/sha256/frozen): one-shot and
// streamed in 1/7/64/65-byte pieces (drivers/sha256.tl) against hashlib, on
// the tl0 rounds, on x86_jit.tl's plain x86-64 rounds (sha256_use_x86) and,
// when cpuid reports SHA-NI, on its SHA-NI code (sha256_use_shani; the code
// tl-exec's sha256 precompile runs). Run by scripts/test.sh; exit 1 on mismatch.

var ts_in: [u8; 64] = "tests/crypto/sha256/frozen/msgs.txt.gz";
var ts_exp: [u8; 64] = "tests/crypto/sha256/frozen/expected.txt";
var ts_lab: [u8; CI_STR] = "sha256";
var ts_labn: [u8; CI_STR] = "sha256 (sha-ni)";
var ts_labx: [u8; CI_STR] = "sha256 (x86 jit)";

fn ts_one(ni: u64, lab: u64) -> u64 {
    let pid = ci_spawn(ci_open(bufaddr(ts_in)));
    if pid == 0 {
        if ni == 1 {
            sha256_use_shani();
        }
        if ni == 2 {
            sha256_use_x86();
        }
        exit(sha256_drv_main());
    }
    ci_join(pid);
    return ci_expect(lab, bufaddr(ts_exp), 0, 0);
}

fn main() -> u64 {
    ts_one(0, bufaddr(ts_lab));
    ts_one(2, bufaddr(ts_labx));
    if xjn_have() == 1 {
        ts_one(1, bufaddr(ts_labn));
    }
    return ci_done(bufaddr(ts_lab));
}
