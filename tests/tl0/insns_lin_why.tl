// expect: error error 137
// A loop bounded by a size whose body calls a function at a size with no
// bound (lengths read from memory, keccak256_many's): the call has no
// bound, and the report names its size, not the loop (tl0c/cost.tl: a
// loop bounded by a size is the reason only when nothing in it is).
var buf: [u64; 64];

fn main() -> u64 {
    return many(0, 0) & 1;
}

@insns(1000)
@trusted("reads cnt lengths at lens")
fn many(cnt: u64, lens: u64) -> u64 {
    let s = 0;
    let i = 0;
    while i < cnt fuel 1048576 {
        s = wadd(s, w136(load64(lens + 8 * i)));
        i = i + 1;
    }
    return s;
}

@trusted("sums three words per 136-byte block of n bytes: traps past its fuel")
fn w136(n: u64) -> u64 {
    let s = 0;
    let off = 0;
    while n - off >= 136 fuel 2305843009213693952 {
        s = wadd(s, buf[(off / 136) & 63]);
        s = wadd(s, buf[(off / 136 + 1) & 63]);
        s = wadd(s, buf[(off / 136 + 2) & 63]);
        off = off + 136;
    }
    return s;
}
