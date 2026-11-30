// Golden commonware simplex fixtures: the output of a commonware-consensus
// 2026.10.0 program (bls12381_threshold::vrf over MinSig, namespace TEMPO,
// n = 4, commonware_utils::test_rng; the program is not kept in the tree).
// Line format: drivers/simplex_codec.tl.
// Read at run time from src-tl/consensus/fixtures/cw_simplex_2026_10_0.txt (the
// tests run from the repository root).
var cwf_path: [u8; 64] = "src-tl/consensus/fixtures/cw_simplex_2026_10_0.txt";
var cwf_len: Len;

// The fixture text into dst (at most cap bytes); its length.
@trusted("fixture file read: raw file I/O in sys_read_file") fn cwf_load(dst: u64, cap: u64) -> u64 {
    cwf_len = sys_read_file(bufaddr(cwf_path), dst, cap);
    return cwf_len;
}

@deterministic;
