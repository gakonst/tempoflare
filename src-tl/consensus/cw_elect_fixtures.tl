// Golden commonware simplex leader-election fixtures: the output of a
// commonware-consensus 2026.10.0 program (elector::Random<Sha256> V0/V1 over
// bls12381_threshold::vrf MinSig, namespace TEMPO, n = 4,
// commonware_utils::test_rng; the program is not kept in the tree). Line
// format: drivers/simplex_elect.tl.
// Read at run time from src-tl/consensus/fixtures/cw_elect_2026_10_0.txt (the
// tests run from the repository root).
var cwe_path: [u8; 64] = "src-tl/consensus/fixtures/cw_elect_2026_10_0.txt";
var cwe_len: Len;

// The fixture text into dst (at most cap bytes); its length.
@trusted("fixture file read: raw file I/O in sys_read_file") fn cwe_load(dst: u64, cap: u64) -> u64 {
    cwe_len = sys_read_file(bufaddr(cwe_path), dst, cap);
    return cwe_len;
}

@deterministic;
