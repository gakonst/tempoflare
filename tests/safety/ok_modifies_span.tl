// @modifies of span parameters (tl0c/ensures.tl): sum lists only its call
// count (so its spans are not framed), and nothing it does writes memory;
// run keeps the words it stored at b across "sum(b, 16)" and indexes tab
// with one (without sum's @modifies, reject_modifies_span_use's 65). put
// lists its span out, which it writes.
// Runs: exit 3
var mem: [u8; 16];
var sums: u64;
var tab: [u64; 8];

@span(src, n)
@modifies(sums)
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
