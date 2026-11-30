// expect: error error 60
@budget(stage=Sel, us_tx=1, ratchet=2, field=P.seal_us, per=P.t) fn f() -> u64 { return 0; }
fn main() -> u64 { return 0; }
