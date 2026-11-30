// A counted loop with continue: the step is the body's first top-level
// statement, so every continue comes after it and each pass still steps
// the counter; the fuel of 16 covers i from 0 to 16.
// Runs: exit 15.
var buf: [u8; 16];

@total fn odd_sum(p: u64) -> u64 {
    let n = 0;
    let i = 0;
    while i < 16 fuel 16 {
        i = i + 1;
        if i % 2 == 0 {
            continue;
        }
        n = n | i;
    }
    return n | load8(p);
}

fn main() -> u64 {
    return odd_sum(buf);
}
