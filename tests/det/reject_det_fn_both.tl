// A function both deterministic and escaped: 60.
// Expected: tl0c: error 60 line 4
@deterministic;
@deterministic @nondeterministic("both") fn f() -> u64 { return 0; }
fn main() -> u64 { return f(); }
@legacy;
