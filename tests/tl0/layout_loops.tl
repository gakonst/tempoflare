// expect: exit 0
// expect: stdout "00000045\n08443338\n00002916\n00003151\n00023807\n"
// Loops of every shape gen.tl compiles (nested, break, continue, a counted
// one, a ct_ one whose back edge jumps to its head, one in a small function
// gen inlines) and calls between functions: the same output under any code
// layout (TL_ALIGN_FN, TL_ALIGN_LOOP, TL_TEXT_PAD), which scripts/test.sh's
// tl0layout builds it with.
const M = 0xffffff;

var obuf: [u8; 32];
var tab: [u64; 64];

// v's last 8 decimal digits and a newline
fn print(v: u64) -> u64 {
    let x = v;
    let i = 0;
    while i < 8 fuel 8 {
        obuf[7 - i] = '0' + x % 10;
        x = x / 10;
        i = i + 1;
    }
    obuf[8] = '\n';
    write(1, obuf, 0, 9);
    return 0;
}

fn small_sum(n: u64) -> u64 {
    let s = 0;
    let i = 0;
    while i < n && i < 64 fuel 64 {
        s = ((s & M) + i) & M;
        i = i + 1;
    }
    return s;
}

fn ct_mix(x: u64) -> u64 {
    let h = x & M;
    let i = 0;
    while i < 16 fuel 16 {
        h = (((h & M) ^ ((h & M) >> 7)) * 31) & M;
        i = i + 1;
    }
    return h;
}

fn nested(n: u64) -> u64 {
    let c = 0;
    let i = 0;
    while i < n && i < 40 fuel 40 {
        let j = 0;
        while j < i && j < 30 fuel 40 {
            if (i + j) % 3 != 0 {
                c = ((c & M) + (small_sum(j % 8) & M)) & M;
            }
            if j == 25 && i > 35 {
                break;
            }
            j = j + 1;
        }
        i = i + 1;
    }
    return c;
}

fn fill() -> u64 {
    let i = 0;
    while i < 64 fuel 64 {
        tab[i] = i * i + 1;
        i = i + 1;
    }
    let s = 0;
    let k = 63;
    while k > 0 fuel 64 {
        s = ((s & M) + tab[k] % 97) & M;
        k = k - 1;
    }
    return s;
}

fn main() -> u64 {
    print(small_sum(10));
    print(ct_mix(12345));
    print(nested(40));
    print(fill());
    let t = 0;
    let r = 0;
    while r < 1000 fuel 1000 {
        t = ((t & M) + (nested(r % 7) & M) + (small_sum(r % 13) & M)) & M;
        r = r + 1;
    }
    print(t);
    return 0;
}
