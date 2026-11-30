// expect: error error 136
// An @insns over a callee with a large finite bound (a loop of 1,048,576
// trips) is over its budget: 136, with the callee's bound in the line.
@total fn scan() -> u64 {
    let i = 0;
    let s = 0;
    while i < 1048576 fuel 1048576 {
        i = i + 1;
        s = wadd(s, i);
    }
    return s;
}

@insns(1000)
fn top(k: u64) -> u64 {
    return wadd(scan(), k);
}

fn main() -> u64 {
    return top(1) & 255;
}
