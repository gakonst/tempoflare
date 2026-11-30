// An arena address hashed into a bucket: the bucket differs from run to
// run (the arena's base is mmap's choice). 204; an offset within a page
// (p & 7) is fine.
// Expected: tl0c: error 204 line 10
@deterministic;
var tbl: u64;
fn bucket() -> u64 {
    let p = arena_alloc(64);
    let a = p & 7;
    return (p % 61) + a;
}
fn main() -> u64 { tbl = bucket(); return 0; }
@legacy;
