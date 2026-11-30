// A calldata slice registered with a forged pointer: tp_cd_set's shape
// (exec/tempo.tl), whose @span(p, n) is what makes tp_cd_get's span
// honest. A checked caller passing an address it does not hold as a span
// (here a constant and a 2^40 length) is rejected.
// Expected: tl0c: error 65 line 19 (the call cd_set(0, 4194304, n))
var cdp: [u64; 4];
var cdl: [u64; 4];

@span(p, n) fn cd_set(k: u64, p: u64, n: u64) -> u64 {
    if k < 4 {
        cdp[k] = p;
        cdl[k] = n;
    }
    return 0;
}

fn main() -> u64 {
    let n = 1099511627776;
    cd_set(0, 4194304, n);
    return 0;
}
