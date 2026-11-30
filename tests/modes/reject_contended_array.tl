// tl0c: error 194 line 7.
// An element of a contended global array written outside @atomic: 194.
@mode(contended) var arr: [u64; 8];

fn main() -> u64 {
    let i = 1;
    arr[i] = 2;
    return 0;
}
@legacy;
