// The fix of reject_bound_fork_runtime.tl: the runtime is decoded and
// hashed once, by the @init phase (fk_init), and a block's fork markers
// are the state read and the hash compare, within MARKER_COST.
// Runs: exit 1 (installed by the first block only).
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
var rt_hash: u64;

// Once, at start-up.
@init fn fk_init() -> u64 {
    let i = 0;
    while i < RUNTIME_HEX fuel RUNTIME_HEX {
        runtime_hex[i] = '6';
        i = i + 1;
    }
    rt_hash = fk_decode_hash();
    return 0;
}

// Every block from the fork on: installs the runtime unless the state
// already holds its code.
@bound(MARKER_COST) fn fork_markers() -> u64 {
    if state_code_hash != rt_hash {
        state_code_hash = rt_hash;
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
    fk_init();
    import_block(0);
    import_block(0);
    return installs;
}

@legacy;
