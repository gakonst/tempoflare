// Runs: exit 0. A transaction moves Pending -> Validated -> Executed ->
// Committed in order, a failed step returns 0, and a token is returned
// or ended exactly once on every path.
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
    if ok == 0 {
        return 2;
    }
    let e = tx_exec(ok);
    if e == 0 {
        return 3;
    }
    let c = tx_commit(e);
    if c == 0 {
        return 3;
    }
    return 0;
}
fn reject_zero() -> u64 {
    let p = tx_open(0);
    if p != 0 {
        let ok = tx_validate(p);
        if ok != 0 {
            let e = tx_exec(ok);
            if e != 0 {
                tx_commit(e);
            }
            return 4;
        }
    }
    return 0;
}
fn give_back(v: u64) -> Pending {
    let p = tx_open(v);
    return p;
}
fn pump(n: u64) -> u64 {
    let i = 0;
    while i < n fuel 4 {
        let p = tx_open(5);
        if p == 0 {
            break;
        }
        tx_drop(p);
        i = i + 1;
    }
    return i;
}
fn main() -> u64 {
    if run(7) != 0 {
        return 1;
    }
    if reject_zero() != 0 {
        return 2;
    }
    let p = give_back(3);
    if p != 0 {
        tx_drop(p);
    }
    if pump(3) != 3 {
        return 3;
    }
    if used != 14 {
        return 4;
    }
    return 0;
}
@legacy;
