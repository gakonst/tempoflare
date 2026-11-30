// Runs: exit 40. The fixed versions: a value assigned inside a block is
// checked again after it; a loop checks what its body assigns before the
// next turn uses it, and again after the loop; a block that only reads chain keeps it checked; and
// a let inside a block that shadows chain ends with the block.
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
        chain = tz_chain_ok();
    }
    if chain == 0 {
        return 2;
    }
    if seen == 0 {
        tz_commit(chain);
        let chain = 7;
        seen = chain;
    }
    let i = 0;
    while i < 2 fuel 2 {
        chain = tz_chain_ok();
        if chain == 0 {
            return 3;
        }
        tz_commit(chain);
        i = i + 1;
    }
    if chain == 0 {
        return 4;
    }
    return tz_commit(chain);
}
@legacy;
