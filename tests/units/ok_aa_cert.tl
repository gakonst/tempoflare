// Runs: exit 0. The fixed shapes: hd_aa checks the chain id before it
// collects the fee (AaChainOk), cct_try sends only a verified certificate
// (CertOk), and nonces and heights keep their units (tl0c/units.tl).
unit Nonce;
unit BlockNum;
sealed AaChainOk = hd_chain_ok;
sealed CertOk = cwv_cert;
var tx_chain: u64;
var env_chain: u64;
var collected: u64;
var sent: u64;
var height: BlockNum;
fn hd_chain_ok() -> AaChainOk {
    if tx_chain != env_chain {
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
    if cok == 0 {
        return 20;
    }
    return hd_aa_collect(cok, fee);
}
fn cwv_cert(identity: u64) -> CertOk {
    return identity == 7;
}
fn cct_keep(ok: CertOk, len: u64) -> u64 {
    sent = sent + len;
    return 1;
}
fn cct_try(identity: u64, len: u64) -> u64 {
    let ok = cwv_cert(identity);
    if ok == 1 {
        return cct_keep(ok, len);
    }
    return 0;
}
fn next_nonce(n: Nonce) -> Nonce {
    return n + 1;
}
fn main() -> u64 {
    tx_chain = 4217;
    env_chain = 4217;
    height = 10;
    let h: BlockNum = height + 1;
    let n = next_nonce(4);
    if hd_aa(5) != 0 || cct_try(7, 200) != 1 || cct_try(8, 200) != 0 || n != 5 || h != 11 {
        return 1;
    }
    return 0;
}
@legacy;
