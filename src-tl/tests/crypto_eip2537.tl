// EIP-2537 precompiles and hash_to_G2 on committed data, as
// tests/crypto/eip2537/run.sh minus the gzipped MSM sets (which need gzip):
// every uncompressed EIP-2537 / go-ethereum JSON set (tests/crypto/eip2537/
// *.json, the precompile from the file name) and the RFC 9380 J.10.1
// vectors (rfc9380_g2.txt). drivers/eip2537.tl checks each record. Run by
// scripts/test.sh.

var te_path: [u8; 96];
var te_dir: [u8; 32] = "tests/crypto/eip2537/";
// "op name " pairs; op 0 is the RFC 9380 text format.
var te_list: [u8; 1024] = "11 add_G1_bls.json 13 add_G2_bls.json 11 fail-add_G1_bls.json 13 fail-add_G2_bls.json 17 fail-map_fp2_to_G2_bls.json 16 fail-map_fp_to_G1_bls.json 12 fail-msm_G1_bls.json 14 fail-msm_G2_bls.json 15 fail-pairing_check_bls.json 11 geth-blsG1Add.json 13 geth-blsG2Add.json 16 geth-blsMapG1.json 17 geth-blsMapG2.json 15 geth-blsPairing.json 11 geth-fail-blsG1Add.json 12 geth-fail-blsG1MultiExp.json 13 geth-fail-blsG2Add.json 14 geth-fail-blsG2MultiExp.json 16 geth-fail-blsMapG1.json 17 geth-fail-blsMapG2.json 15 geth-fail-blsPairing.json 17 map_fp2_to_G2_bls.json 16 map_fp_to_G1_bls.json 15 pairing_check_bls.json 12 pippenger-msm_G1.json 14 pippenger-msm_G2.json 0 rfc9380_g2.txt ";
var te_lab: [u8; 64];
var te_all: [u8; CI_STR] = "eip2537";

fn main() -> u64 {
    let p = 0;
    let it = 0;
    while it < 1024 && p < 1024 && te_list[p] != 0 fuel 1024 {
        it = it + 1;
        let op = 0;
        let d = 0;
        while d < 4 && p < 1024 && te_list[p] != ' ' fuel 4 {
            if op < 1000 {
                op = op * 10 + (te_list[p] & 15);
            }
            p = p + 1;
            d = d + 1;
        }
        p = p + 1;
        let n = 0;
        while n < 32 && te_dir[n] != 0 fuel 32 {
            te_path[n] = te_dir[n];
            n = n + 1;
        }
        let k = 0;
        while k < 63 && n < 95 && p < 1024 && te_list[p] != ' ' fuel 64 {
            te_path[n] = te_list[p];
            te_lab[k] = te_list[p];
            n = n + 1;
            k = k + 1;
            p = p + 1;
        }
        te_path[n] = 0;
        te_lab[k] = 0;
        p = p + 1;
        dv_op = op;
        let pid = ci_spawn(ci_open(bufaddr(te_path)));
        if pid == 0 {
            exit(eip2537_drv_main());
        }
        ci_join(pid);
        let ok = ci_lastnum(2);
        ci_self(bufaddr(te_lab), ok, wadd(ok, ci_lastnum(4)));
    }
    return ci_done(bufaddr(te_all));
}
