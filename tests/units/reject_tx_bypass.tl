// tl0c: error 115 line 33. A second path (a simulation, a builder) applies
// a transaction without tx_run's checks.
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
    let chain = tz_chain_ok();
    if chain == 0 {
        return 10;
    }
    let v: TxValid = 1;
    return tz_apply(v, chain, gl);
}
fn sim_run() -> u64 {
    let chain = tz_chain_ok();
    if chain != 0 {
        return tz_apply(1, chain, 21000);
    }
    return 10;
}
fn main() -> u64 {
    tz_chain = 4217;
    env_chain = 4217;
    return tx_run();
}
@legacy;
