// sugar: compound assignments += -= *= &= |= ^= <<= >>= on a local, a
// global and an element; E binding as loosely as the operator is
// parenthesised (x -= a - b is x = x - (a - b)). Runs: exit 0.
var g: u64;
var arr: [u64; 4];
fn main() -> u64 {
    let x = 10;
    x = x + 5;
    x = x - (3 - 1);
    x = x * (2 + 1);
    x = x & 0xff;
    x = x | 1 << 8;
    x = x ^ (3 | 4);
    x = x << 2;
    x = x >> 1;
    g = g + x;
    g = g - 1;
    arr[2] = arr[2] + 7;
    arr[2] = arr[2] * arr[2];
    let i = 1;
    arr[i + 1] = arr[i + 1] - 9;
    if x != ((((15 - 2) * 3) & 255 | 256) ^ 7) << 2 >> 1 || g != x - 1 || arr[2] != 40 {
        return 1;
    }
    return 0;
}
@legacy;
