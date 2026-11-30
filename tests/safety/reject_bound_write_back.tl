// Past bug class: per-transaction work linear in the block (tempolang#214).
// After every transaction tp_write_back wrote every account the block had
// cached back to the state store, not the ones the transaction changed, so
// the block journal grew with the square of the block's transactions
// (56,083 records where 6,696 were needed on a replay). The block pipeline
// is @roots, so its execution stage must carry a bound, written in the
// block's real limits: TX_COST steps for each of at most MAX_TXS
// transactions. The write-back loops over the cache inside the
// transaction loop, MAX_TXS * MAX_CACHE steps, and the bound fails.
// Expected: tl0c: error 62 line 50 (exec_txs costs more than its bound)
const MAX_TXS = 65536;          // transactions a block may hold (node/import.tl IMP_MAX_TX)
const MAX_CACHE = 65536;        // accounts a block may cache (exec/tempo.tl's account cache)
const TX_COST = 48;             // steps a transaction may take outside the EVM
const HDR_COST = 16;            // steps the header checks may take
var tx_from: [u64; MAX_TXS];
var tx_to: [u64; MAX_TXS];
var tx_val: [u64; MAX_TXS];
var live: [u8; MAX_CACHE];
var bal: [u64; MAX_CACHE];
var stored: [u64; MAX_CACHE];   // the state store's copy
var n_writes: u64;              // records the store's block journal took

fn apply_tx(t: u64) -> u64 {
    let f = tx_from[t] % MAX_CACHE;
    let r = tx_to[t] % MAX_CACHE;
    let v = tx_val[t];
    if bal[f] < v {
        return 0;
    }
    bal[f] = bal[f] - v;
    bal[r] = bal[r] + v;
    live[f] = 1;
    live[r] = 1;
    return 1;
}

// After a transaction: every cached account goes back to the store.
fn write_back() -> u64 {
    let i = 0;
    while i < MAX_CACHE fuel MAX_CACHE {
        if live[i] == 1 {
            stored[i] = bal[i];
            n_writes = n_writes + 1;
        }
        i = i + 1;
    }
    return 0;
}

@bound(TX_COST * MAX_TXS) fn exec_txs(n: u64) -> u64 { // <- error
    let t = 0;
    while t < n && t < MAX_TXS fuel MAX_TXS {
        apply_tx(t);
        write_back();
        t = t + 1;
    }
    return 0;
}

@bound(HDR_COST) fn check_header(n: u64) -> u64 {
    if n > MAX_TXS {
        return 1;
    }
    return 0;
}

// The block pipeline: each stage it calls is a root.
@roots fn import_block(n: u64) -> u64 {
    if check_header(n) != 0 {
        return 1;
    }
    exec_txs(n);
    return 0;
}

fn main() -> u64 {
    bal[1] = 100;
    tx_from[0] = 1;
    tx_to[0] = 2;
    tx_val[0] = 40;
    tx_from[1] = 2;
    tx_to[1] = 3;
    tx_val[1] = 10;
    tx_from[2] = 1;
    tx_to[2] = 3;
    tx_val[2] = 5;
    import_block(3);
    return n_writes;
}

@legacy;
