// tl0c: error 115 line 24. Before #145 tx_run had no chain-id check: with
// tz_apply asking for a ChainOk, the old code cannot make one.
// Shape of src-tl/exec/tx.tl's tx_run / tz_apply (tl0c/units.tl).
sealed TxValid = tx_run;
sealed ChainOk = tz_chain_ok;
unit Gas;
var tz_chain: u64;
var env_chain: u64;
var tz_rpc: u64;
var applied: u64;
fn tz_chain_ok() -> ChainOk {
    if tz_rpc == 0 && tz_chain != env_chain {
        return 0;
    }
    return 1;
}
fn tz_apply(v: TxValid, chain: ChainOk, gl: Gas) -> u64 {
    applied = applied + 1;
    return 0;
}
fn tx_run() -> u64 {
    let gl: Gas = 21000;
    let v: TxValid = 1;
    return tz_apply(v, 1, gl);
}
fn main() -> u64 {
    tz_chain = 4217;
    env_chain = 4217;
    return tx_run();
}
@legacy;
