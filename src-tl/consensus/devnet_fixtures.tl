// Finalization certificates captured from a live 4-of-5 validator Tempo
// devnet (tempo v1.18.3, chain 1337, T13 at genesis, epoch 0) over its RPC
// (consensus_getFinalization). Line format: drivers/simplex_devnet.tl.
// Read at run time from src-tl/consensus/fixtures/devnet_t13_finalizations.txt (the
// tests run from the repository root).
var dvf_path: [u8; 64] = "src-tl/consensus/fixtures/devnet_t13_finalizations.txt";
var dvf_len: Len;

// The fixture text into dst (at most cap bytes); its length.
@trusted("fixture file read: raw file I/O in sys_read_file") fn dvf_load(dst: u64, cap: u64) -> u64 {
    dvf_len = sys_read_file(bufaddr(dvf_path), dst, cap);
    return dvf_len;
}

@deterministic;
