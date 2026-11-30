// expect: exit 42
// @budget(stage=, us_tx=, ratchet=, field=, per=): per-stage budgets
// (docs/engine/budgets.md), metadata for the bench (tlc build0 syms, one
// "budget" line each; check0 "budgets N"), no effect on the code. Several
// on one function, keys in any order, parts a.b of a stage a.
@budget(stage=select, us_tx=0.5, ratchet=16, field=PP.sel_us|P.s*1000, per=PP.nt)
@budget(stage=select.merge, us_tx=0.3, ratchet=12.5, field=P.merge_us, per=PP.nt)
fn pick(x: u64) -> u64 {
    return x + 1;
}

@budget(per=P.t, field=PP.call_us-PP.sel_us+PD.wait_us*2, ratchet=0.05, us_tx=0.0, stage=done)
@total fn done(x: u64) -> u64 {
    if x > 1000 {
        return 0;
    }
    return x * 2;
}

@budget(stage=finalize, us_tx=1.0, ratchet=4.8, field=F.fin_us, per=F.txs)
fn fin() -> u64 {
    return 0;
}

fn main() -> u64 {
    return done(pick(20)) + fin();
}
