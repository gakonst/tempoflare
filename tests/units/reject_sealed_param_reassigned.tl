// tl0c: error 116 line 17. A sealed parameter is checked on entry, but an
// assignment to it drops that: the value passed on is no longer the one
// the caller ruled non-zero.
sealed ChainOk = tz_chain_ok;
var chain_id: u64;
fn tz_chain_ok() -> ChainOk {
    if chain_id != 4217 {
        return 0;
    }
    return 1;
}
fn tz_commit(chain: ChainOk) -> u64 {
    return 0;
}
fn tz_apply(chain: ChainOk) -> u64 {
    chain = tz_chain_ok();
    return tz_commit(chain);
}
fn main() -> u64 {
    chain_id = 4217;
    let chain = tz_chain_ok();
    if chain == 0 {
        return 1;
    }
    return tz_apply(chain);
}
@legacy;
