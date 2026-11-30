// BN254 precompiles (crypto/bn254_precompile.tl over crypto/bn254.tl) on
// the committed vectors: go-ethereum's bn256{Add,ScalarMul,Pairing}.json and
// hand-built invalid inputs (tests/crypto/bn254/published.txt) and 40 frozen
// random add / mul / pairing cases checked by py_ecc
// (tests/crypto/bn254/frozen/random.txt), each on crypto/bn254_jit.tl's
// generated code and on crypto/bn254.tl, then the differential of
// tests/crypto/bn254/diff.txt (random and edge inputs on both engines).
// drivers/bn254.tl checks each line and exits 1 on a mismatch. Run by
// scripts/test.sh.

var tbn_f0: [u8; 64] = "tests/crypto/bn254/published.txt";
var tbn_f1: [u8; 64] = "tests/crypto/bn254/frozen/random.txt";
var tbn_f2: [u8; 64] = "tests/crypto/bn254/diff.txt";
var tbn_lab: [u8; CI_STR] = "bn254";

fn tbn_one(path: u64) -> u64 {
    let pid = ci_spawn(ci_open(path));
    if pid == 0 {
        exit(bn254_drv_main());
    }
    ci_join(pid);
    return ci_self(bufaddr(tbn_lab), ci_lastnum(2), ci_lastnum(4));
}

fn main() -> u64 {
    tbn_one(bufaddr(tbn_f0));
    tbn_one(bufaddr(tbn_f1));
    tbn_one(bufaddr(tbn_f2));
    return ci_done(bufaddr(tbn_lab));
}
