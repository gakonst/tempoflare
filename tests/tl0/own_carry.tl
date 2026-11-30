// expect: reject
// Intrinsic names are reserved (error 19): a function named carry or not
// would replace the intrinsic for the whole build.
fn carry() -> u64 { return 9; }
fn main() -> u64 { return carry(); }
@legacy;
