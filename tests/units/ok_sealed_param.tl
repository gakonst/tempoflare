// A sealed parameter is checked on entry: tz_apply passes its ChainOk on
// without testing it again, since tx_run (its only way in) had to rule it
// non-zero first (116 at that call). Runs: exit 0.
sealed ChainOk = tz_chain_ok;
var chain_id: u64;
var applied: u64;
fn tz_chain_ok() -> ChainOk {
    if chain_id != 4217 {
        return 0;
    }
    return 1;
}
fn tz_commit(chain: ChainOk) -> u64 {
    applied = applied + 1;
    return 0;
}
fn tz_apply(chain: ChainOk) -> u64 {
    return tz_commit(chain);
}
fn tx_run() -> u64 {
    let chain = tz_chain_ok();
    if chain == 0 {
        return 1;
    }
    return tz_apply(chain);
}
fn main() -> u64 {
    chain_id = 4217;
    tx_run();
    return applied - 1;
}
@legacy;
