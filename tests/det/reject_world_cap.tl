// A world capability that is not one of clock, rand, net, disk, spawn,
// env, host: 208.
// Expected: tl0c: error 208 line 5
@deterministic;
world os { gpu: f; }
fn f() -> u64 { return 0; }
fn main() -> u64 { return f(); }
@legacy;
