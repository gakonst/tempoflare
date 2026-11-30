// node/hex.tl's copies against a plain front-to-back byte copy: hd_copy
// with each constant length it folds (8, 16, 20, 32, 64: vcopy when the
// destination is before the source or n or more past it), hd_cp32, and
// hd_copy_n for every n up to 140 and some longer ones (its 32-byte vcopy
// steps, words, bytes), each at every destination from 72 before to 72
// past the source, so every overlap is covered: the copy repeats the
// pattern when the destination is less than n past the source (hd_cp32:
// the four words front to back it always was).

var hw_buf: [u8; 1024];
var hw_ref: [u8; 1024];

@trusted("test: indexes below 1024") fn hw_fill(k: u64) -> u64 {
    let i = 0;
    while i < 1024 fuel 1024 {
        let v = ((i * 131 + k * 7) >> 3) & 255;
        hw_buf[i] = v;
        hw_ref[i] = v;
        i = i + 1;
    }
    return 0;
}

@trusted("test: d, s and n inside the 1024-byte buffers") fn hw_ref_copy(d: u64, s: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 1024 {
        hw_ref[d + i] = hw_ref[s + i];
        i = i + 1;
    }
    return 0;
}

// hd_cp32's reference: four words front to back, each read whole before
// it is written (as the store64 / load64 pairs it replaced).
@trusted("test: d and s inside the 1024-byte buffers") fn hw_ref_words(d: u64, s: u64) -> u64 {
    let b = bufaddr(hw_ref);
    let k = 0;
    while k < 4 fuel 4 {
        store64(b + d + 8 * k, load64(b + s + 8 * k));
        k = k + 1;
    }
    return 0;
}

@trusted("test: compares the two 1024-byte buffers") fn hw_same() -> u64 {
    let i = 0;
    while i < 1024 fuel 1024 {
        if hw_buf[i] != hw_ref[i] {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

// One copy of n bytes from offset s to offset d in hw_buf by form f: 0
// hd_copy_n, 1 hd_copy with this n, 2 hd_copy with a constant n, 3 hd_cp32.
@trusted("test: d, s and n inside the 1024-byte buffer") fn hw_do(f: u64, d: u64, s: u64, n: u64) -> u64 {
    let b = bufaddr(hw_buf);
    if f == 0 {
        return hd_copy_n(b + d, b + s, n);
    }
    if f == 1 {
        return hd_copy(b + d, b + s, n);
    }
    if f == 3 {
        return hd_cp32(b + d, b + s);
    }
    if n == 8 {
        return hd_copy(b + d, b + s, 8);
    }
    if n == 16 {
        return hd_copy(b + d, b + s, 16);
    }
    if n == 20 {
        return hd_copy(b + d, b + s, 20);
    }
    if n == 32 {
        return hd_copy(b + d, b + s, 32);
    }
    return hd_copy(b + d, b + s, 64);
}

// Every destination from s - 72 to s + 72 for form f and length n: 0 when
// all match, else 1 + the first bad delta.
fn hw_all(f: u64, n: u64) -> u64 {
    let s = 400;
    let dd = 0;
    while dd <= 144 fuel 145 {
        let d = s + dd - 72;
        hw_fill(n + dd);
        hw_do(f, d, s, n);
        if f == 3 {
            hw_ref_words(d, s);
        } else {
            hw_ref_copy(d, s, n);
        }
        if hw_same() == 0 {
            return 1 + dd;
        }
        dd = dd + 1;
    }
    return 0;
}

fn main() -> u64 {
    let n = 0;
    while n <= 140 fuel 141 {
        if hw_all(0, n) != 0 {
            return 10;
        }
        if hw_all(1, n) != 0 {
            return 11;
        }
        n = n + 1;
    }
    if hw_all(0, 200) != 0 || hw_all(0, 255) != 0 || hw_all(0, 300) != 0 || hw_all(1, 300) != 0 {
        return 12;
    }
    if hw_all(2, 8) != 0 || hw_all(2, 16) != 0 || hw_all(2, 20) != 0 || hw_all(2, 32) != 0 || hw_all(2, 64) != 0 {
        return 13;
    }
    if hw_all(3, 32) != 0 {
        return 14;
    }
    return 0;
}
