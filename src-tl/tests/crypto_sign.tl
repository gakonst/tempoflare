// secp256k1 signing (secp256k1_sign.tl) on the frozen vectors
// (tests/crypto/secp256k1/frozen): published RFC 6979 signatures, edge keys
// and hashes, random cases against coincurve's sign_recoverable, rejected
// keys; then the round trip, every signature recovering its public key
// through ecrecover (rt_in.txt is run.sh's awk of the signatures). Run by
// scripts/test.sh; exit 1 on any mismatch.

var tg_in: [u8; 64] = "tests/crypto/secp256k1/frozen/sign_in.txt";
var tg_exp: [u8; 64] = "tests/crypto/secp256k1/frozen/sign_exp.txt";
var tg_rin: [u8; 64] = "tests/crypto/secp256k1/frozen/rt_in.txt";
var tg_rexp: [u8; 64] = "tests/crypto/secp256k1/frozen/rt_exp.txt";
var tg_l1: [u8; CI_STR] = "sign";
var tg_l2: [u8; CI_STR] = "sign -> ecrecover round trip";
var tg_l3: [u8; CI_STR] = "secp256k1 sign";

fn main() -> u64 {
    let pid = ci_spawn(ci_open(bufaddr(tg_in)));
    if pid == 0 {
        exit(sign_drv_main());
    }
    ci_join(pid);
    ci_expect(bufaddr(tg_l1), bufaddr(tg_exp), 0, 0);
    pid = ci_spawn(ci_open(bufaddr(tg_rin)));
    if pid == 0 {
        drv_mode = 0;
        exit(ecrecover_drv_main());
    }
    ci_join(pid);
    ci_expect(bufaddr(tg_l2), bufaddr(tg_rexp), 0, 0);
    return ci_done(bufaddr(tg_l3));
}
