// Past bug class (c): unbounded loop in a bounded function. Block building
// walked the whole mempool to pick transactions, so a full pool (POOL_CAP)
// made the proposer overrun its slot budget and miss its block.
// Expected: tl0c: error 62 line 13 (the loop's POOL_CAP iterations exceed @bound(5000))
const POOL_CAP = 100000;
const MAX_BLOCK_TXS = 500;
var pool_fee: [u64; POOL_CAP];
var pool_n: u64;
var block: [u64; MAX_BLOCK_TXS];
@capacity(MAX_BLOCK_TXS, drop) var block_n: u64;

// Pick the transactions paying at least min_fee into the block.
@run @bound(5000) fn propose(min_fee: u64) -> u64 { // <- error
    block_n = 0;
    let n = pool_n;
    let i = 0;
    while i < n fuel POOL_CAP {
        if pool_fee[i] >= min_fee && block_n < MAX_BLOCK_TXS {
            block[block_n] = i;
            block_n = block_n + 1;
        }
        i = i + 1;
    }
    return block_n;
}

fn main() -> u64 {
    pool_n = 1000;
    let i = 0;
    while i < 1000 fuel 1000 {
        pool_fee[i] = i % 7;
        i = i + 1;
    }
    return propose(5) % 256;
}
@legacy;
