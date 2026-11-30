// sugar: ? on tl0's 0-means-failed tokens. let t = f(x)?; is
// let t = f(x); if t == 0 { return 0; } (return; without a result), so a
// session token is checked non-zero before its use (127) as the plain form
// is (tests/session/ok_tx.tl's protocol). Runs: exit 0.
session Tx {
    -> Pending by tx_open;
    Pending -> Validated by tx_validate;
    Validated -> Executed by tx_exec;
    Executed -> Committed by tx_commit;
    Pending -> by tx_drop;
}
var slot_v: [u64; 8];
var slot_n: u64;
var used: u64;
var hits: u64;
fn tx_open(v: u64) -> Pending {
    if slot_n >= 7 {
        return 0;
    }
    slot_n = slot_n + 1;
    slot_v[slot_n] = v;
    return slot_n;
}
fn tx_validate(p: Pending) -> Validated {
    if slot_v[p] == 0 {
        return 0;
    }
    return p;
}
fn tx_exec(v: Validated) -> Executed {
    used = used + slot_v[v];
    return v;
}
fn tx_commit(e: Executed) -> Committed {
    slot_v[e] = 0;
    return e;
}
fn tx_drop(p: Pending) -> u64 {
    slot_v[p] = 0;
    return 0;
}
fn run(v: u64) -> Committed {
    let p = tx_open(v); if p == 0 { return 0; }
    let ok = tx_validate(p); if ok == 0 { return 0; }
    let e = tx_exec(ok); if e == 0 { return 0; }
    return tx_commit(e);
}
fn count(v: u64) -> u64 {
    if v > 3 {
        return 0;
    }
    return v + 1;
}
fn bump(v: u64) {
    let k = 0;
    k = count(v); if k == 0 { return; }
    if count(k) == 0 { return; }
    hits = hits + k;
}
fn main() -> u64 {
    if run(7) == 0 {
        return 1;
    }
    if run(0) != 0 {
        return 2;
    }
    bump(1);
    bump(9);
    if used != 7 || hits != 2 {
        return 3;
    }
    return 0;
}
@legacy;
