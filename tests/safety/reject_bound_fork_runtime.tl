// Past bug class: once-only work done per block (tempolang#202). From T13
// every block re-installs the live Zone runtimes (tempo_fork_markers ->
// fk_install), and each call decoded ~26 KB of runtime hex and hashed it
// before comparing code hashes: 61% of block time on a mainnet replay. As
// a stage of the @roots block pipeline the fork markers need a bound in
// what a block may spend on them, a state read and a hash compare
// (MARKER_COST), and decoding the runtime is RUNTIME_LEN steps over it.
// Expected: tl0c: error 62 line 45 (fork_markers costs more than its bound)
const MAX_TXS = 65536;          // transactions a block may hold (node/import.tl IMP_MAX_TX)
const TX_COST = 16;             // steps a transaction may take outside the EVM
const MARKER_COST = 64;         // steps the fork markers may take per block:
                                // a state read and a hash compare per runtime
const RUNTIME_LEN = 26624;      // bytes of the Zone runtime (~26 KB)
const RUNTIME_HEX = 2 * RUNTIME_LEN;
const HASH_MASK = 72057594037927935;   // 2^56 - 1
var runtime_hex: [u8; RUNTIME_HEX];    // the runtime as the chainspec ships it
var code: [u8; RUNTIME_LEN];
var state_code_hash: u64;       // the code hash the state holds for the runtime
var installs: u64;
var tx_gas: [u64; MAX_TXS];
var gas_used: u64;

fn hexval(c: u64) -> u64 {
    if c >= 'a' {
        return (c - 'a' + 10) & 15;
    }
    return (c - '0') & 15;
}

// Decodes the runtime's hex and hashes the code.
fn fk_decode_hash() -> u64 {
    let i = 0;
    let h = 0;
    while i < RUNTIME_LEN fuel RUNTIME_LEN {
        let b = hexval(runtime_hex[2 * i]) * 16 + hexval(runtime_hex[2 * i + 1]);
        code[i] = b;
        h = ((h & HASH_MASK) * 31 + b) & HASH_MASK;
        i = i + 1;
    }
    return h;
}

// Every block from the fork on: installs the runtime unless the state
// already holds its code.
@bound(MARKER_COST) fn fork_markers() -> u64 { // <- error
    let h = fk_decode_hash();
    if state_code_hash != h {
        state_code_hash = h;
        installs = installs + 1;
    }
    return 0;
}

@bound(TX_COST * MAX_TXS) fn exec_txs(n: u64) -> u64 {
    let t = 0;
    gas_used = 0;
    while t < n && t < MAX_TXS fuel MAX_TXS {
        gas_used = gas_used + (tx_gas[t] & HASH_MASK);
        t = t + 1;
    }
    return 0;
}

// The block pipeline: each stage it calls is a root.
@roots fn import_block(n: u64) -> u64 {
    fork_markers();
    exec_txs(n);
    return 0;
}

fn main() -> u64 {
    let i = 0;
    while i < RUNTIME_HEX fuel RUNTIME_HEX {
        runtime_hex[i] = '6';
        i = i + 1;
    }
    import_block(0);
    import_block(0);
    return installs;
}

@legacy;
