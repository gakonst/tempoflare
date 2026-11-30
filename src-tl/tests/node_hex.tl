// node/vectors.tl's get_hex (the replay's hex input, 16 digits per step
// through hex16 and the digit pairs after them) against a plain decoder: every
// even length 0..80 digits, lowercase, uppercase and mixed, with and without 0x,
// ending at a space, a newline or the end of input, at every alignment of
// the input buffer. "bad": the token on stdin must exit 5 (src-tl/tests/
// node_hex.run: a bad digit inside or after the first 16, an odd count).
// "long 20": the token into a 20-byte destination; a longer one must exit 5
// before get_hex stores past it.

var nh_rng: u64;
var nh_out: [u8; 256];
var nh_ref: [u8; 256];

fn nh_next() -> u64 {
    nh_rng = wadd(wmul(nh_rng, 6364136223846793005), 1442695040888963407);
    return nh_rng >> 33;
}

fn nh_digit(v: u64, style: u64) -> u64 {
    if v < 10 {
        return '0' + v;
    }
    if style == 1 || (style == 2 && nh_next() % 2 == 0) {
        return 'A' + v - 10;
    }
    return 'a' + v - 10;
}

// One case: align, prefix 0x?, n digits in style, terminator kind; 0 if ok.
fn nh_case(align: u64, pfx: u64, n: u64, style: u64, term: u64) -> u64 {
    if align > 16 || n > 160 {
        return 5;
    }
    let m = 0;
    let i = 0;
    while i < align fuel 16 {
        inb[m] = ' ';
        m = m + 1;
        i = i + 1;
    }
    if pfx == 1 {
        inb[m] = '0';
        inb[m + 1] = 'x';
        m = m + 2;
    }
    i = 0;
    let hi = 0;
    while i < n fuel 160 {
        let v = nh_next() % 16;
        if i % 2 == 0 {
            hi = v * 16;
            nh_ref[i / 2] = hi;
        } else {
            nh_ref[i / 2] = (hi & 240) + v;
        }
        inb[m] = nh_digit(v, style);
        m = m + 1;
        i = i + 1;
    }
    if term == 1 {
        inb[m] = ' ';
        m = m + 1;
        inb[m] = 'x';
        m = m + 1;
    } else if term == 2 {
        inb[m] = '\n';
        m = m + 1;
    }
    in_len = m;
    ip = 0;
    // cap is the token's own length: get_hex fills it and stores nothing past it
    let h = n / 2;
    nh_out[h] = 0xa5;
    let got = get_hex(bufaddr(nh_out), h);
    if got != h {
        return 1;
    }
    if nh_out[h] != 0xa5 {
        return 4;
    }
    i = 0;
    while i < h fuel 80 {
        if nh_out[i] != nh_ref[i] {
            return 2;
        }
        i = i + 1;
    }
    // the token's end is where the next read starts
    if term == 1 {
        let p = ip;
        if p >= IN_CAP {
            return 3;
        }
        if inb[p] != ' ' {
            return 3;
        }
    }
    return 0;
}

fn main() -> u64 {
    if argc() == 2 {
        read_in();
        ip = 0;
        get_tag();
        get_hex(bufaddr(nh_out), 256);
        return 0;
    }
    // "long 20": the token into a 20-byte destination (exit 5 past it)
    if argc() == 3 {
        read_in();
        ip = 0;
        get_tag();
        if get_hex(bufaddr(nh_out), 20) > 20 {
            return 1;
        }
        return 0;
    }
    nh_rng = 7;
    let cases = 0;
    let n = 0;
    while n <= 80 fuel 81 {
        let align = 0;
        while align < 8 fuel 8 {
            let k = 0;
            while k < 18 fuel 18 {
                // an empty token before a space would read the next word
                let e = 0;
                if n > 0 || k / 6 != 1 {
                    e = nh_case(align, k % 2, n, (k / 2) % 3, k / 6);
                    if cases < 1000000 {
                        cases = cases + 1;
                    }
                }
                if e != 0 {
                    put_num(n);
                    put(' ');
                    put_num(align);
                    put(' ');
                    put_num(k);
                    put(' ');
                    put_num(e);
                    put('\n');
                    flush();
                    return 1;
                }
                k = k + 1;
            }
            align = align + 1;
        }
        n = n + 2;
    }
    put_num(cases);
    put('\n');
    flush();
    return 0;
}
