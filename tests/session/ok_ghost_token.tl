// Runs: exit 0. Validation tokens and a session token carried as ghost
// parameters (tl0c/modes.tl: erased, no register, slot or argument), the
// shape of node/handler.tl's TxJournal: a journal opens only with the chain
// and intrinsic tokens its checks made, its writes are uses of the open
// journal, and it ends once. Compiled without the ghost parameters (and
// without the use line) it gives the same bytes.
sealed ChainOk = chain_ok;
sealed IntrOk = intr_ok;
session Jr {
    -> JrOpen by jr_open;
    JrOpen -> by jr_drop;
    JrOpen -> by jr_close;
    JrOpen: jr_write;
}
var bal: u64;
var log_n: u64;
fn chain_ok(c: u64) -> ChainOk {
    if c != 7 {
        return 0;
    }
    return 1;
}
fn intr_ok(gl: u64) -> IntrOk {
    if gl < 21 {
        return 0;
    }
    return 1;
}
@ghost(cok, iok) fn jr_open(cok: ChainOk, iok: IntrOk) -> JrOpen {
    log_n = 0;
    return 1;
}
@ghost(j) fn jr_write(v: u64, j: JrOpen) -> u64 {
    bal = bal + v;
    log_n = log_n + 1;
    return 0;
}
fn jr_drop(j: JrOpen) -> u64 {
    bal = bal - log_n;
    return 1;
}
fn jr_close(j: JrOpen) -> u64 {
    return 0;
}
fn apply(c: u64, gl: u64) -> u64 {
    let cok = chain_ok(c);
    if cok == 0 {
        return 2;
    }
    let iok = intr_ok(gl);
    if iok == 0 {
        return 3;
    }
    let j = jr_open(cok, iok);
    if j == 0 {
        return 4;
    }
    jr_write(1, j);
    if gl > 100 {
        return jr_drop(j);
    }
    return jr_close(j);
}
fn main() -> u64 {
    if apply(7, 30) != 0 || apply(8, 30) != 2 || apply(7, 3) != 3 || apply(7, 200) != 1 {
        return 1;
    }
    if bal != 1 {
        return 2;
    }
    return 0;
}
@legacy;
