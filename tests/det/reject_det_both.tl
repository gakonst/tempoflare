// A file both deterministic and escaped: 208 at the escape.
// Expected: tl0c: error 208 line 4
@deterministic;
@nondeterministic("both");
fn main() -> u64 { return 0; }
@legacy;
