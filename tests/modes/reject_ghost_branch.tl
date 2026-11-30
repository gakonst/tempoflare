// tl0c: error 197 line 4.
// A ghost read by a branch: 197.
@ghost(cap) fn f(n: u64, cap: u64) -> u64 {
    if n < cap {
        return 1;
    }
    return 0;
}

fn main() -> u64 {
    return f(1, 2);
}
@legacy;
