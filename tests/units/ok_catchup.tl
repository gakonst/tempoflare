// tl0c accepts: the catch-up path as resolver.tl has it. A slot's BodyOk is
// written with the block, read back and checked before the store, and a
// fee hook runs on a checked ChainOk after "if chain == 0 { return }".
sealed BodyOk = rv_body_ok;
sealed ChainOk = tz_chain_ok;
var root_ok: u64;
var stored: u64;
var collected: u64;
var sy_bok: [BodyOk; 4];
fn rv_body_ok(b: u64, n: u64) -> BodyOk {
    if root_ok == 0 {
        return 0;
    }
    return 1;
}
fn tz_chain_ok() -> ChainOk {
    return 1;
}
fn rv_sy_keep(ok: BodyOk, s: u64) -> u64 {
    sy_bok[s] = ok;
    return 1;
}
fn rv_sy_store(ok: BodyOk, s: u64) -> u64 {
    stored = stored + 1;
    return 1;
}
fn rv_sy_done(s: u64) -> u64 {
    let bok = sy_bok[s];
    if bok == 0 {
        return 0;
    }
    return rv_sy_store(bok, s);
}
fn tempo_tx_pre(chain: ChainOk, gl: u64) -> u64 {
    collected = collected + gl;
    return 0;
}
fn tz_apply(chain: ChainOk, gl: u64) -> u64 {
    if chain == 0 {
        return 1;
    }
    return tempo_tx_pre(chain, gl);
}
fn main() -> u64 {
    root_ok = 1;
    let ok = rv_body_ok(0, 0);
    if ok == 0 {
        return 1;
    }
    rv_sy_keep(ok, 2);
    if rv_sy_done(2) != 1 {
        return 1;
    }
    let c = tz_chain_ok();
    if c == 0 {
        return 1;
    }
    return tz_apply(c, 5);
}
@legacy;
