// @modifies of span parameters: ok_modifies_span without sum's @modifies,
// so the call may write any memory and run's index is not proven.
// Expected: tl0c: error 65 line LINE
var mem: [u8; 16];
var sums: u64;
var tab: [u64; 8];

@span(src, n)
fn sum(src: u64, n: u64) -> u64 {
    let s = 0;
    let i = 0;
    while i < 2 fuel 2 {
        s = wadd(s, load64(src + i * 8));
        i = i + 1;
    }
    if sums < 1000000 {
        sums = sums + 1;
    }
    return s;
}

@span(out, 8)
@modifies(out)
fn put(out: u64, v: u64) -> u64 {
    store64(out, v);
    return 0;
}

fn run() -> u64 {
    let b = bufaddr(mem);
    put(b, 1);
    store64(b, 3);
    store64(b + 8, 4);
    let s = sum(b, 16);
    tab[load64(b)] = s;
    tab[load64(b + 8)] = s;
    return load64(b);
}

fn main() -> u64 {
    return run();
}
