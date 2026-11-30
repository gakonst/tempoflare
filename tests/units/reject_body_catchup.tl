// tl0c: error 116 line 31. The catch-up path storing a slot's block as
// Finalized without looking at the slot's BodyOk: a slot not in state 3
// holds no checked block. Shape of src-tl/net/resolver.tl's rv_sy_done.
sealed BodyOk = rv_body_ok;
var root_ok: u64;
var stored: u64;
var sy_bok: [BodyOk; 4];
fn rv_body_ok(b: u64, n: u64) -> BodyOk {
    if root_ok == 0 {
        return 0;
    }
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
fn rv_sy_resp(s: u64, b: u64, n: u64) -> u64 {
    let ok = rv_body_ok(b, n);
    if ok == 0 {
        return 0;
    }
    return rv_sy_keep(ok, s);
}
fn rv_sy_done(s: u64) -> u64 {
    let bok = sy_bok[s];
    return rv_sy_store(bok, s);
}
fn main() -> u64 {
    root_ok = 1;
    rv_sy_resp(1, 0, 0);
    return rv_sy_done(1) - 1;
}
@legacy;
