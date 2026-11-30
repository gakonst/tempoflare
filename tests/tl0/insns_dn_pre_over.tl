// expect: error error 136
// A down-counter's symbolic trips with a numeric bound beside them
// (@pre): dtail's 8-byte loop runs at most n / 8 times and its byte tail,
// continuing down from where it stopped, at most 7, so its form is 59 +
// 13 * n / 8, over the stated 3 * n / 2, and build0 stops with 136.
var w: [u64; 64];

@insns(60 + 3 * n / 2)
@trusted("8-byte steps down from n, then single steps down from there: traps past its fuel")
@pre(n <= 1048576) fn dtail(n: u64) -> u64 {
    let s = 0;
    let j = n;
    while j >= 8 fuel 1048576 {
        j = j - 8;
        s = wadd(s, w[(j / 8) & 63]);
    }
    while j > 0 fuel 1048576 {
        j = j - 1;
        s = wadd(s, 1);
    }
    return s;
}

fn main() -> u64 {
    return dtail(19) & 1;
}
