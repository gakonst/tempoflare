// The fuel must cover the steps from each loop's own counter entry value,
// with a loop inside it: the outer counter steps 11 times from 0, one more
// than its fuel of 10, while the inner loop's counter enters at 1.
// tl0c: error 65 line 10
var buf: [u8; 32];

@total fn nest(p: u64) -> u64 {
    let n = 0;
    let w0 = 0;
    while w0 < 11 fuel 10 {
        let w1 = 1;
        while w1 <= 10 fuel 10 {
            n = n ^ w1;
            w1 = w1 + 1;
            break;
        }
        w0 = w0 + 1;
    }
    return n;
}

fn main() -> u64 {
    return nest(buf[0]);
}
