// 3 != x says nothing about x's range. The rule mutation test (a number
// on the left of != flipped to <=) accepted this program, which traps
// for x = 4.
var a: [u64; 4];

fn f(x: u64) -> u64 {
    if 3 != x {
        return a[x];
    }
    return 0;
}

fn main() -> u64 {
    return f(4);
}
