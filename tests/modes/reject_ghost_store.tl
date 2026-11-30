// tl0c: error 197 line 4.
// A ghost stored to memory: 197.
@ghost(cap) fn f(p: u64, cap: u64) -> u64 {
    store64(p, cap);
    return 0;
}

fn main() -> u64 {
    return 0;
}
@legacy;
