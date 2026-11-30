// expect: error error 136
// @insns bounds the paths that return: the arm that calls die (which never
// returns) counts nothing, but the arm that returns heavy (single-stepped
// at 528 instructions) is over a budget of 500: 136.
@total fn heavy(x: u64) -> u64 {
    let i = 0;
    let s = x;
    while i < 64 fuel 64 {
        i = i + 1;
        s = wadd(s, i * 3);
    }
    return s;
}

fn die(x: u64) -> ! {
    let s = heavy(x);
    exit(42 + (s & 0));
    return 0;
}

@insns(500)
fn check(k: u64) -> u64 {
    if k == 3 {
        die(k);
    }
    if k == 5 {
        return heavy(k);
    }
    return k + 1;
}

fn main() -> u64 {
    return check(5) & 255;
}
