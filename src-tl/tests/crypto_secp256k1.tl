// secp256k1 ecrecover, as tests/crypto/secp256k1/run.sh checks it but on
// committed data: the frozen coincurve vectors (frozen/vectors.txt, addr
// mode), the precompile format (precompile_vectors.txt: go-ethereum's
// ecRecover.json plus edge cases; field 2 is the expected output) and real
// Tempo transactions (tempo_txs.txt: the sender, field 5, must recover).
// Each set runs three times: on the tl0 code and on secp256k1_jit.tl's
// generated code (secp256k1_use_jit), with mulx / adcx / adox where the CPU
// has them and with the plain mul forms; drivers/secp256k1_jit_check.tl
// then checks the generated field, scalar and point routines and crafted
// ecrecover inputs against the tl0 code, both ways. Run by scripts/test.sh;
// exit 1 on any mismatch.

var te_vec: [u8; 64] = "tests/crypto/secp256k1/frozen/vectors.txt";
var te_exp: [u8; 64] = "tests/crypto/secp256k1/frozen/expected.txt";
var te_pre: [u8; 64] = "tests/crypto/secp256k1/precompile_vectors.txt";
var te_tx: [u8; 64] = "tests/crypto/secp256k1/tempo_txs.txt";
var te_l1: [u8; CI_STR] = "ecrecover";
var te_l2: [u8; CI_STR] = "ecrecover precompile";
var te_l3: [u8; CI_STR] = "tempo tx sender";
var te_l1j: [u8; CI_STR] = "ecrecover (jit)";
var te_l2j: [u8; CI_STR] = "ecrecover precompile (jit)";
var te_l3j: [u8; CI_STR] = "tempo tx sender (jit)";
var te_l1p: [u8; CI_STR] = "ecrecover (jit, plain mul)";
var te_l2p: [u8; CI_STR] = "ecrecover precompile (jit, plain mul)";
var te_l3p: [u8; CI_STR] = "tempo tx sender (jit, plain mul)";
var te_l4: [u8; CI_STR] = "secp256k1";
var te_l5: [u8; CI_STR] = "jit vs tl0 routines";
var te_l5p: [u8; CI_STR] = "jit vs tl0 routines (plain mul)";

// drivers/secp256k1_jit_check.tl in a child (adx_off 1: plain mul forms).
fn te_jitcheck(adx_off: u64, lab: u64) -> u64 {
    let pid = ci_spawn(ci_memin(bufaddr(te_l4), 0));
    if pid == 0 {
        kj_adx_off = adx_off;
        exit(sjc_main());
    }
    ci_join(pid);
    return ci_self(lab, ci_lastnum(3), ci_lastnum(4));
}

fn te_run(path: u64, mode: u64, jit: u64) -> u64 {
    let pid = ci_spawn(ci_open(path));
    if pid == 0 {
        if jit == 2 {
            kj_adx_off = 1;
        }
        if jit != 0 && secp256k1_use_jit() != 1 {
            exit(3);
        }
        drv_mode = mode;
        exit(ecrecover_drv_main());
    }
    return ci_join(pid);
}

fn te_sets(jit: u64, l1: u64, l2: u64, l3: u64) -> u64 {
    te_run(bufaddr(te_vec), 'a', jit);
    ci_expect(l1, bufaddr(te_exp), 0, 0);
    te_run(bufaddr(te_pre), 'p', jit);
    ci_expect(l2, bufaddr(te_pre), 0, 2);
    te_run(bufaddr(te_tx), 'a', jit);
    return ci_expect(l3, bufaddr(te_tx), 3, 5);
}

fn main() -> u64 {
    te_sets(0, bufaddr(te_l1), bufaddr(te_l2), bufaddr(te_l3));
    te_sets(1, bufaddr(te_l1j), bufaddr(te_l2j), bufaddr(te_l3j));
    te_sets(2, bufaddr(te_l1p), bufaddr(te_l2p), bufaddr(te_l3p));
    te_jitcheck(0, bufaddr(te_l5));
    te_jitcheck(1, bufaddr(te_l5p));
    return ci_done(bufaddr(te_l4));
}
