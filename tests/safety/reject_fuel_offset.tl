// The fuel must cover the steps from the counter's entry value: from 23 to
// 32 is 9 steps, one more than the fuel of 8, so the fuel trap is unproven
// in a @total function.
// tl0c: error 65 line 10
var buf: [u8; 32];

@total fn low9(p: u64) -> u64 {
    let n = 0;
    let i = 23;
    while i < 32 fuel 8 {
        n = n ^ i;
        i = i + 1;
    }
    return n;
}

fn main() -> u64 {
    return low9(buf);
}
