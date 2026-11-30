// Wrap caps (sf_wrap_ok): a ring index stepped by a top-level
// "s = s + 16;" and reset by the very next statement "if s == 160 { s = 0; }"
// enters at 0, a multiple of 16, so it is a multiple of 16 at most 144 at
// the loop's head and tab[s + 15] stays inside the 160 entries. Intervals
// alone join 0 with 16..159 there. blake2f.tl's round loop has this shape.
// Runs: exit 102 (ten rounds sum tab[s + 15] = s + 15 over s = 0, 16 .. 144: 870 mod 256)
var tab: [u64; 160];

fn fill() -> u64 {
    let i = 0;
    while i < 160 fuel 160 {
        tab[i] = i;
        i = i + 1;
    }
    return 0;
}

fn spin(r: u64) -> u64 {
    let i = 0;
    let s = 0;
    let acc = 0;
    while i < r && i < 1000 fuel 1000 {
        acc = (acc + tab[s + 15]) & 255;
        s = s + 16;
        if s == 160 {
            s = 0;
        }
        i = i + 1;
    }
    return acc;
}

fn main() -> u64 {
    fill();
    return spin(10);
}
