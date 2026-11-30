// Runs: exit 0. The fixed shape (#225): every answer goes through rv_block_ok.
// Shape of src-tl/net/resolver.tl's fetched-block path (tl0c/units.tl):
// a block a peer served is taken only with a BodyOk from rv_block_ok, which
// checks the header's digest and the body against the header.
sealed BodyOk = rv_block_ok;
var rv_hash_ok: u64;
var rv_body_good: u64;
var rv_taken: u64;
fn rv_block_hash(b: u64, n: u64) -> u64 {
    return rv_hash_ok;
}
fn rv_body_ok(b: u64, n: u64) -> u64 {
    return rv_body_good;
}
fn rv_block_ok(b: u64, n: u64) -> BodyOk {
    if rv_block_hash(b, n) == 0 {
        return 0;
    }
    if rv_body_ok(b, n) == 0 {
        return 0;
    }
    return 1;
}
fn rv_take(ok: BodyOk, b: u64, n: u64) -> u64 {
    rv_taken = rv_taken + 1;
    return 2;
}
fn rv_on_answer(b: u64, n: u64) -> u64 {
    let ok = rv_block_ok(b, n);
    if ok == 0 {
        return 0;
    }
    return rv_take(ok, b, n);
}
fn main() -> u64 {
    rv_hash_ok = 1;
    rv_body_good = 1;
    return rv_on_answer(0, 0) - 2;
}
@legacy;
