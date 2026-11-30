// A continue before the step skips it, so a pass need not step the
// counter and the fuel trap is unproven in a @total function.
// tl0c: error 65 line 9
var buf: [u8; 16];

@total fn skip(p: u64) -> u64 {
    let n = 0;
    let i = 0;
    while i < 16 fuel 16 {
        if load8(p + (i & 15)) == 0 {
            continue;
        }
        i = i + 1;
        n = n ^ i;
    }
    return n;
}

fn main() -> u64 {
    return skip(buf);
}
