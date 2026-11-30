// tl0c: error 115 line 26. Fees collected for a transaction whose chain id
// was never checked: tempo_tx_pre takes the ChainOk only tz_chain_ok makes.
// Shape of src-tl/exec/tx.tl's tz_apply and node/handler.tl.
sealed ChainOk = tz_chain_ok;
unit Gas;
var tx_chain: u64;
var our_chain: u64;
var collected: u64;
fn tz_chain_ok() -> ChainOk {
    if tx_chain != our_chain {
        return 0;
    }
    return 1;
}
fn tempo_tx_pre(chain: ChainOk, sender: u64, gl: Gas) -> u64 {
    collected = collected + gl;
    return 0;
}
fn tz_apply(chain: ChainOk, sender: u64, gl: Gas) -> u64 {
    if chain == 0 {
        return 1;
    }
    return tempo_tx_pre(chain, sender, gl);
}
fn zone_pre(sender: u64, gl: Gas) -> u64 {
    return tempo_tx_pre(1, sender, gl);
}
fn main() -> u64 {
    let c = tz_chain_ok();
    if c == 0 {
        return 1;
    }
    tz_apply(c, 1, 21000);
    return zone_pre(1, 21000);
}
@legacy;
