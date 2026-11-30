// expect: reject
// Intrinsic names are reserved (error 19): stage0 silently ignored a
// function named exit (calls still went to the intrinsic); tl0c rejects it.
fn exit(a: u64) -> u64 { return 1; } fn main() -> u64 { exit(3); return 0; }
@legacy;
