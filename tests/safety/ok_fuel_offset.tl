// A loop whose counter starts at a constant above 0: the fuel covers the
// steps from its entry value to the bound (8 here, from 24 to 32), not the
// bound itself, since the body only steps the counter up.
// Runs: exit 31.
var buf: [u8; 32];

@total fn low8(p: u64) -> u64 {
    let n = 0;
    let i = 24;
    while i < 32 fuel 8 {
        n = n | i;
        i = i + 1;
    }
    return n;
}

fn main() -> u64 {
    return low8(buf);
}
