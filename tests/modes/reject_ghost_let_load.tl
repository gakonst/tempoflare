// tl0c: error 197 line 5.
// A ghost let that loads (it could fault; a ghost is total): 197.
fn main() -> u64 {
    let p = arena_alloc(8);
    let g = ghost(load64(p));
    return 0;
}
@legacy;
