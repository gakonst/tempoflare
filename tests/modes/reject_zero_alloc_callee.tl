// tl0c: error 196 line 13.
// A callee that maps memory, reached from a @zero_alloc function (the
// summary composed over the call graph): 196 at the call.
fn grow(n: u64) -> u64 {
    return mmap(n);
}

fn mid(n: u64) -> u64 {
    return grow(n) + 1;
}

@zero_alloc fn hot(n: u64) -> u64 {
    return mid(n);
}

fn main() -> u64 {
    hot(4096);
    return 0;
}
@legacy;
