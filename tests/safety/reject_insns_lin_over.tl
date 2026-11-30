// A linear @insns budget below the bound: copy's loop body runs n times
// at 10 instructions, over the stated 9 * n, so build0 stops with 136
// (coefficient by coefficient: no size makes 16 + 10 * n fit under
// 40 + 9 * n for every n >= 0, though it fits up to n = 24).
var buf: [u64; 64];

@pre(n <= 64)
@insns(40 + 9 * n)
fn copy(n: u64) -> u64 {
    let i = 0;
    let s = 0;
    while i < n fuel 64 {
        s = wadd(s, buf[i]);
        i = i + 1;
    }
    return s;
}

fn main() -> u64 {
    return copy(3);
}
