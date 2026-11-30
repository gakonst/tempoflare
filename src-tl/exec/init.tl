// tl-exec init.tl: exec_init() runs every one-time allocation and table
// setup of tl-exec once, at startup, so the run entries (tx_run, pc_call,
// lg_hash, er_root, exec_block_begin / na_exec_tx, the state-test per-case
// paths) never allocate or take a first-call branch. Every driver main calls
// it first (root-hashing drivers add er_init, root.tl); node_adapter.tl's
// na_init calls it, and the node calls na_init once from its own init.
// Node-safe: only files a node build links (no root.tl, store/, json).
// Prefix ei_.

@deterministic;

var ei_ready: u64;

fn exec_init() -> u64 {
    if ei_ready == 1 {
        return 0;
    }
    ei_ready = 1;
    ei_crypto_init();
    // tl-exec
    w_init();
    sx_init();
    ei_evm_init();
    fk_init();       // forks.tl scratch and the Zone runtime decode buffer
    lg_init();
    pc_init();       // pc_out, pc_blk, the hash memo
    pcm_init();
    pck_init();
    ei_jit_init();   // b2f_jit, xj_sha256, the SHA-NI path and its cpuid probe
    return 0;
}

// ---- calls into files not checked yet ----

// The crypto lanes' tables (their own first-call checks stay, now dead on
// run paths).
fn ei_crypto_init() -> u64 {
    if k_ready == 0 {
        keccak_init();
    }
    sha256_init();
    sk_init();
    bn_init();
    p2_init();
    bls2537_init();
    return 0;
}

// evm.tl's ev_init (frame heap mmap, ev_* scratch, code-analysis cache),
// tz_init, and tempo.tl's tp_init, in this order.
fn ei_evm_init() -> u64 {
    ev_init();
    tz_init();
    tp_init();
    return 0;
}

// pc_jit.tl's pc_jit_init, or the Zone SPF core's src-tl/spf/pc_nojit.tl
// (@total) in its place.
fn ei_jit_init() -> u64 {
    // wasm: no generated code (the precompiles' tl0 paths, pc_jit_mode 2)
    if TL_WASM != 0 {
        pc_jit_mode = 2;
    }
    return pc_jit_init();
}
