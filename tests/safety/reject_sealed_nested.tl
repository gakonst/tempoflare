// tl0c: error 116 line 28. An assignment to a sealed local inside a nested
// block holds past the block: chain is checked, then given a new
// tz_chain_ok() inside the if that nothing rules non-zero, and passed on.
// tl0c once restored the checked fact when the block ended (exit 40).
sealed ChainOk = tz_chain_ok;
var chain_id: u64;
var seen: u64;
fn tz_chain_ok() -> ChainOk {
    if chain_id != 4217 {
        return 0;
    }
    return 1;
}
fn tz_commit(chain: ChainOk) -> u64 {
    seen = seen + 1;
    return 40;
}
fn main() -> u64 {
    chain_id = 4217;
    let chain = tz_chain_ok();
    if chain == 0 {
        return 1;
    }
    if seen == 0 {
        chain_id = 5;
        chain = tz_chain_ok();
    }
    return tz_commit(chain);
}
@legacy;
