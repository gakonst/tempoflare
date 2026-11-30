// getrandom outside the seam: 202.
// Expected: tl0c: error 202 line 7
@deterministic
fn pick(n: u64) -> u64 {
    let b = arena_alloc(8);
    if n == 0 { return 0; }
    syscall6(318, b, 8, 0, 0, 0, 0);
    return load64(b) - load64(b);
}
fn main() -> u64 { return pick(4); }
@legacy;
