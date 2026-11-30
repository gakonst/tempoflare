// Arguments and the environment are the world's (env): argc outside a seam
// is 203.
// Expected: tl0c: error 203 line 5
@deterministic;
fn nargs() -> u64 { return argc(); }
fn main() -> u64 { return nargs() & 0; }
@legacy;
