// Test driver for src-tl/crypto/sha256.tl, linked by tests/crypto_sha256.tl.
// One hex message per line on stdin (empty line = empty message); prints
// its SHA-256, computed both in one call and streamed in pieces of 1, 7, 64
// and 65 bytes; any disagreement prints MISMATCH and exits 1.

var first: [u8; 32];

fn hx(c: u64) -> u64 {
    if c >= '0' && c <= '9' {
        return c - '0';
    }
    if c >= 'a' && c <= 'f' {
        return c - 'a' + 10;
    }
    exit(4);
    return 0;
}

fn nib(v: u64) -> u64 {
    if v < 10 {
        return '0' + v;
    }
    return 'a' + v - 10;
}

@span(mem, n) @pre(n <= MAX_SRC && piece <= 65)
fn streamed(mem: u64, n: u64, piece: u64) -> u64 {
    sha256_init();
    let p = 0;
    let it = 0;
    while p < n && it < MAX_SRC fuel MAX_SRC {
        it = it + 1;
        let rest = n - p;
        let k = piece;
        if rest < piece {
            k = rest;
        }
        sha256_update(mem + p, k);
        p = p + k;
    }
    sha256_final();
    let i = 0;
    while i < 32 fuel 32 {
        if s2out[i] != first[i] {
            return 1;
        }
        i = i + 1;
    }
    return 0;
}

fn sha256_drv_main() -> u64 {
    read_all();
    let mem = rt_alloc(MAX_SRC);
    let pos = 0;
    let bad = 0;
    let ln = 0;
    while pos < len && ln < MAX_SRC fuel MAX_SRC {
        ln = ln + 1;
        let e = pos;
        while e < len && src[e] != '\n' fuel MAX_SRC {
            e = e + 1;
        }
        let n = 0;
        if e > pos {
            n = (e - pos) / 2;
        }
        let i = 0;
        while i < n fuel MAX_SRC {
            let a = pos + 2 * i;
            if a + 1 >= len {
                break;
            }
            store8(mem + i, hx(src[a]) * 16 + hx(src[a + 1]));
            i = i + 1;
        }
        sha256_mem(mem, n);
        i = 0;
        while i < 32 fuel 32 {
            first[i] = s2out[i];
            put(nib(s2out[i] >> 4));
            put(nib(s2out[i] & 15));
            i = i + 1;
        }
        put('\n');
        bad = bad | streamed(mem, n, 1);
        bad = bad | streamed(mem, n, 7);
        bad = bad | streamed(mem, n, 64);
        bad = bad | streamed(mem, n, 65);
        pos = e + 1;
    }
    if bad != 0 {
        put('M'); put('I'); put('S'); put('M'); put('A'); put('T'); put('C'); put('H'); put('\n');
        flush();
        return 1;
    }
    flush();
    return 0;
}
