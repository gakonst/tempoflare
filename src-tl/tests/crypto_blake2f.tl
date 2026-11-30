// EIP-152 blake2f on the committed vectors: tests/crypto/blake2f/published.txt
// and 300 frozen random vectors checked against hashlib.blake2b
// (tests/crypto/blake2f/frozen/random.txt.gz), each on the tl0 rounds and
// on x86_jit.tl's generated blake2b code (b2f_jit, as tl-exec's precompile
// runs it). drivers/blake2f.tl checks each line and exits 1 on a mismatch.
// Run by scripts/test.sh.

var tb2f_f0: [u8; 64] = "tests/crypto/blake2f/published.txt";
var tb2f_f1: [u8; 64] = "tests/crypto/blake2f/frozen/random.txt.gz";
var tb2f_lab: [u8; CI_STR] = "blake2f";
var tb2f_labj: [u8; CI_STR] = "blake2f (jit)";

fn tb2f_one(path: u64, jit: u64) -> u64 {
    let pid = ci_spawn(ci_open(path));
    if pid == 0 {
        if jit == 1 {
            b2f_jit = xj_blake2b_build();
        }
        exit(blake2f_drv_main());
    }
    ci_join(pid);
    if jit == 1 {
        return ci_self(bufaddr(tb2f_labj), ci_lastnum(2), ci_lastnum(4));
    }
    return ci_self(bufaddr(tb2f_lab), ci_lastnum(2), ci_lastnum(4));
}

fn main() -> u64 {
    tb2f_one(bufaddr(tb2f_f0), 0);
    tb2f_one(bufaddr(tb2f_f1), 0);
    tb2f_one(bufaddr(tb2f_f0), 1);
    tb2f_one(bufaddr(tb2f_f1), 1);
    return ci_done(bufaddr(tb2f_lab));
}
