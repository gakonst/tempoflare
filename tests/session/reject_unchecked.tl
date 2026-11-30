// tl0c: error 127 line 52. A Validated is executed without checking that its
// validation passed: the 0 of a failed step would be executed (the class
// of #644: an RPC answer replayed with nothing staged).
// A transaction's lifecycle as a session (tl0c/session.tl): a slot is
// opened Pending, validated, executed, then committed.
session Tx {
    -> Pending by tx_open;
    Pending -> Validated by tx_validate;
    Validated -> Executed by tx_exec;
    Executed -> Committed by tx_commit;
    Pending -> by tx_drop;
    Validated: tx_gas;
}
var slot_v: [u64; 8];
var slot_n: u64;
var used: u64;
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
fn tx_gas(v: Validated) -> u64 {
    return slot_v[v] * 2;
}
fn tx_exec(v: Validated) -> Executed {
    used = used + tx_gas(v);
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
fn run(v: u64) -> u64 {
    let p = tx_open(v);
    if p == 0 {
        return 1;
    }
    let ok = tx_validate(p);
    let e = tx_exec(ok);
    if e == 0 {
        return 2;
    }
    tx_commit(e);
    return 0;
}
fn main() -> u64 {
    return run(7);
}
@legacy;
