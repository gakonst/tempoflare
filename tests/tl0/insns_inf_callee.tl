// expect: error error 137
// A callee whose bound is past 2^62 (three nested loops of 2^24 trips) has
// none, and neither has a function that calls it on a path that returns:
// an @insns over it is 137, never a small number.
@total fn deep() -> u64 {
    let s = 0;
    let i = 0;
    while i < 16777216 fuel 16777216 {
        i = i + 1;
        let j = 0;
        while j < 16777216 fuel 16777216 {
            j = j + 1;
            let k = 0;
            while k < 16777216 fuel 16777216 {
                k = k + 1;
                s = s ^ k;
            }
        }
    }
    return s;
}

@insns(1000)
fn top(k: u64) -> u64 {
    if k == 7 {
        return 0;
    }
    return deep() ^ k;
}

fn main() -> u64 {
    return top(7) & 255;
}
