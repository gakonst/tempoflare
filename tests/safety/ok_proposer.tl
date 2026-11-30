// Past bug class (c), fixed: the pool is kept in fee order, so the
// proposer takes at most MAX_BLOCK_TXS candidates from its front; the loop's
// fuel is MAX_BLOCK_TXS, not POOL_CAP, and @bound(5000) holds.
// Runs: exit 244 (500 picks of 1000, all fees >= 1; 500 % 256).
const POOL_CAP = 100000;
const MAX_BLOCK_TXS = 500;
var pool_fee: [u64; POOL_CAP];
var pool_n: u64;
var block: [u64; MAX_BLOCK_TXS];
var block_n: u64;

// Pick the best transactions paying at least min_fee (the pool is sorted by
// fee, highest first).
@run @bound(5000) fn propose(min_fee: u64) -> u64 {
    block_n = 0;
    let n = pool_n;
    let i = 0;
    while i < MAX_BLOCK_TXS && i < n fuel MAX_BLOCK_TXS {
        if pool_fee[i] < min_fee {
            break;
        }
        block[i] = i;
        block_n = i + 1;
        i = i + 1;
    }
    return block_n;
}

fn main() -> u64 {
    pool_n = 1000;
    let i = 0;
    while i < 1000 fuel 1000 {
        pool_fee[i] = 1000 - i;
        i = i + 1;
    }
    return propose(1) % 256;
}
@legacy;
