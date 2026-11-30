// expect: error error 136
// Whole trips under the bound: w136 at 135 counts its constant and no
// block (tl0c/cost.tl ic_ss*), 29 for b135, over the stated 28.
var buf: [u64; 64];

fn main() -> u64 {
    return b135() & 1;
}

@insns(28)
fn b135() -> u64 {
    return w136(135);
}

@trusted("counts the 136-byte blocks of n bytes: traps past its fuel")
fn w136(n: u64) -> u64 {
    let s = 0;
    let off = 0;
    while n - off >= 136 fuel 1048576 {
        s = wadd(s, buf[(off / 136) & 63]);
        off = off + 136;
    }
    return s;
}
