// A sub-span call whose offset is a global: arguments run left to right,
// so bigy() sets gy between the length 32 - gy and the pointer x + gy, and
// sum8r would read [x + 1000, x + 1032) of a 32-byte block.
// Expected: tl0c: error 65 line 30 (the call sum8r(...))
const SPAN_MAX = 140737488355328;
@range(70368744177664) var gy: u64;

@trusted("arena_alloc halts when the arena is full") @span(return, n) fn take(n: u64) -> u64 {
    return arena_alloc(n);
}

@total @span(p, n) fn sum8r(n: u64, z: u64, p: u64) -> u64 {
    let s = 0;
    let i = 0;
    while i < n fuel SPAN_MAX {
        s = s ^ load8(p + i);
        i = i + 1;
    }
    return s ^ z;
}

fn bigy() -> u64 {
    gy = 1000;
    return 0;
}

fn main() -> u64 {
    let x = take(32);
    gy = 0;
    return sum8r(32 - gy, bigy(), x + gy);
}
