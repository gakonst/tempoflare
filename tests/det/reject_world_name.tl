// A seam that names a var, not a function: 208. (A name the program does
// not define at all is skipped: one world file serves every build.)
// Expected: tl0c: error 208 line 5
@deterministic;
world os { clock: no_such_fn; }
var no_such_fn: u64;
fn main() -> u64 { return 0; }
@legacy;
