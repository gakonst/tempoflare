// BLS12-381, every stage of tests/crypto/bls/run.sh on committed data: the
// RFC 9380 appendix J.9.1 / K.1 vectors (rfc9380_g1.txt), the frozen py_ecc
// vectors per stage (tests/crypto/bls/frozen/<stage>.txt) and the frozen
// commonware MinSig vectors (frozen/commonware_minsig.txt), the subgroup
// membership vectors (frozen/subgroup.txt), the kernel differential
// (jitdiff.txt) and the scalar multiplications (ctmul.txt). Each
// line carries its expected tokens; drivers/bls_test.tl compares and
// exits 1 on a failure. Run by scripts/test.sh.

var tb_path: [u8; 64];
var tb_dir: [u8; 32] = "tests/crypto/bls/frozen/";
var tb_rfc: [u8; 64] = "tests/crypto/bls/rfc9380_g1.txt";
var tb_names: [u8; 96] = "fp tower curve pairing h2c minsig fr threshold commonware_minsig subgroup jitdiff ctmul ";
var tb_lab: [u8; CI_STR];
var tb_l0: [u8; CI_STR] = "bls rfc9380";
var tb_all: [u8; CI_STR] = "bls";

fn tb_stage(path: u64, label: u64) -> u64 {
    let pid = ci_spawn(ci_open(path));
    if pid == 0 {
        exit(bls_test_drv_main());
    }
    ci_join(pid);
    let ok = ci_lastnum(2);
    return ci_self(label, ok, wadd(ok, ci_lastnum(4)));
}

fn main() -> u64 {
    tb_stage(bufaddr(tb_rfc), bufaddr(tb_l0));
    let p = 0;
    let it = 0;
    while it < 96 && p < 96 && tb_names[p] != 0 fuel 96 {
        it = it + 1;
        let n = 0;
        while n < 32 && tb_dir[n] != 0 fuel 32 {
            tb_path[n] = tb_dir[n];
            n = n + 1;
        }
        tb_lab[0] = 'b';
        tb_lab[1] = 'l';
        tb_lab[2] = 's';
        tb_lab[3] = ' ';
        let k = 4;
        while k < 28 && n < 59 && p < 96 && tb_names[p] != ' ' fuel 24 {
            tb_path[n] = tb_names[p];
            tb_lab[k] = tb_names[p];
            n = n + 1;
            k = k + 1;
            p = p + 1;
        }
        tb_lab[k] = 0;
        tb_path[n] = '.';
        tb_path[n + 1] = 't';
        tb_path[n + 2] = 'x';
        tb_path[n + 3] = 't';
        tb_path[n + 4] = 0;
        p = p + 1;
        tb_stage(bufaddr(tb_path), bufaddr(tb_lab));
    }
    return ci_done(bufaddr(tb_all));
}
