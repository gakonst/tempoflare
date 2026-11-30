// Runs: exit 0
// The kept loads of unique spans (tl0c/modes.tl md_cse_*): a schoolbook
// multiply-accumulate of 4-word numbers into d, written plainly. With a and
// b unique each word of a and b is loaded once and kept across the stores
// to d (mac4); without (mac4p, the same body) every use reloads it. Both
// agree.
@span(d, 64, a, 32, b, 32) @mode(a: unique, b: unique) fn mac4(d: u64, a: u64, b: u64) -> u64 {
    store64(d, load64(d) + load64(a) * load64(b));
    store64(d + 8, load64(d + 8) + load64(a) * load64(b + 8) + load64(a + 8) * load64(b));
    store64(d + 16, load64(d + 16) + load64(a) * load64(b + 16) + load64(a + 8) * load64(b + 8) + load64(a + 16) * load64(b));
    store64(d + 24, load64(d + 24) + load64(a) * load64(b + 24) + load64(a + 8) * load64(b + 16) + load64(a + 16) * load64(b + 8) + load64(a + 24) * load64(b));
    store64(d + 32, load64(d + 32) + load64(a + 8) * load64(b + 24) + load64(a + 16) * load64(b + 16) + load64(a + 24) * load64(b + 8));
    store64(d + 40, load64(d + 40) + load64(a + 16) * load64(b + 24) + load64(a + 24) * load64(b + 16));
    store64(d + 48, load64(d + 48) + load64(a + 24) * load64(b + 24));
    return 0;
}

@span(d, 64, a, 32, b, 32) fn mac4p(d: u64, a: u64, b: u64) -> u64 {
    store64(d, load64(d) + load64(a) * load64(b));
    store64(d + 8, load64(d + 8) + load64(a) * load64(b + 8) + load64(a + 8) * load64(b));
    store64(d + 16, load64(d + 16) + load64(a) * load64(b + 16) + load64(a + 8) * load64(b + 8) + load64(a + 16) * load64(b));
    store64(d + 24, load64(d + 24) + load64(a) * load64(b + 24) + load64(a + 8) * load64(b + 16) + load64(a + 16) * load64(b + 8) + load64(a + 24) * load64(b));
    store64(d + 32, load64(d + 32) + load64(a + 8) * load64(b + 24) + load64(a + 16) * load64(b + 16) + load64(a + 24) * load64(b + 8));
    store64(d + 40, load64(d + 40) + load64(a + 16) * load64(b + 24) + load64(a + 24) * load64(b + 16));
    store64(d + 48, load64(d + 48) + load64(a + 24) * load64(b + 24));
    return 0;
}

var x: [u64; 4];
var y: [u64; 4];
var r1: [u64; 8];
var r2: [u64; 8];

fn main() -> u64 {
    let i = 0;
    while i < 4 fuel 4 {
        x[i] = 3 + i;
        y[i] = 11 + 2 * i;
        i = i + 1;
    }
    let k = 0;
    while k < 1000 fuel 1000 {
        mac4(r1, x, y);
        mac4p(r2, x, y);
        k = k + 1;
    }
    let j = 0;
    while j < 8 fuel 8 {
        if r1[j] != r2[j] {
            return 1;
        }
        j = j + 1;
    }
    if r1[0] != 33000 {
        return 2;
    }
    return 0;
}
@legacy;
