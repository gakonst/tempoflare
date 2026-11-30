// tl0c: error 116 line 25. A loop's next turn starts after its body's
// assignments: chain is checked before the loop, but the body gives it a
// new, unchecked value, which the next turn passes on.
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
    let i = 0;
    while i < 2 fuel 2 {
        tz_commit(chain);
        chain_id = 5;
        chain = tz_chain_ok();
        i = i + 1;
    }
    return 40;
}
@legacy;
