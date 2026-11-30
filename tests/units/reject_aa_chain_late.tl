// tl0c: error 116 line 22. A 0x76 tx whose fee is collected before its
// chain id is checked: the AaChainOk reaches hd_aa_collect unchecked.
// Shape of src-tl/node/handler.tl's hd_aa (tl0c/units.tl).
sealed AaChainOk = hd_chain_ok;
var tx_chain: u64;
var env_chain: u64;
var hd_rpc: u64;
var collected: u64;
fn hd_chain_ok() -> AaChainOk {
    if hd_rpc == 0 && tx_chain != env_chain {
        return 0;
    }
    return 1;
}
fn hd_aa_collect(cok: AaChainOk, fee: u64) -> u64 {
    collected = collected + fee;
    return 0;
}
fn hd_aa(fee: u64) -> u64 {
    let cok = hd_chain_ok();
    // the fee first, the chain id after
    hd_aa_collect(cok, fee);
    if cok == 0 {
        return 20;
    }
    return 0;
}
fn main() -> u64 {
    tx_chain = 4217;
    env_chain = 1;
    return hd_aa(5);
}
@legacy;
