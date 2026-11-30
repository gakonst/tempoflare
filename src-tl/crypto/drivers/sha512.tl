// Test driver for src-tl/crypto/sha512.tl, linked by tests/crypto_sha512.tl.
// One hex message per line on stdin (empty line = empty message); prints
// its SHA-512, computed both in one call and streamed in pieces of 1, 7, 64
// and 65 bytes; any disagreement prints MISMATCH and exits 1.

var s5d_first: [u8; 64];
var s5d_pc: [u8; 72];

fn s5d_hx(c: u64) -> u64 {
    if c >= '0' && c <= '9' {
        return c - '0';
    }
    if c >= 'a' && c <= 'f' {
        return c - 'a' + 10;
    }
    exit(4);
    return 0;
}

fn s5d_nib(v: u64) -> u64 {
    if v < 10 {
        return '0' + v;
    }
    return 'a' + v - 10;
}

// sha512_update of mem[p .. p + k) (k <= 65), copied through s5d_pc.
@span(mem, n) @pre(k <= 65 && n <= MAX_SRC)
fn s5d_piece(mem: u64, n: u64, p: u64, k: u64) -> u64 {
    if p > n {
        return 0;
    }
    let j = 0;
    while j < k fuel 65 {
        let q = p + j;
        if q >= n {
            return 0;
        }
        s5d_pc[j] = load8(mem + q);
        j = j + 1;
    }
    return sha512_update(bufaddr(s5d_pc), k);
}

@span(mem, n) @pre(n <= MAX_SRC && piece <= 65)
fn s5d_streamed(mem: u64, n: u64, piece: u64) -> u64 {
    sha512_init();
    let p = 0;
    let it = 0;
    while p < n && it < MAX_SRC fuel MAX_SRC {
        it = it + 1;
        let rest = n - p;
        let k = piece;
        if rest < piece {
            k = rest;
        }
        s5d_piece(mem, n, p, k);
        p = p + k;
    }
    sha512_final();
    let i = 0;
    while i < 64 fuel 64 {
        if s5out[i] != s5d_first[i] {
            return 1;
        }
        i = i + 1;
    }
    return 0;
}

fn sha512_drv_main() -> u64 {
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
            store8(mem + i, s5d_hx(src[a]) * 16 + s5d_hx(src[a + 1]));
            i = i + 1;
        }
        sha512_mem(mem, n);
        i = 0;
        while i < 64 fuel 64 {
            s5d_first[i] = s5out[i];
            put(s5d_nib(s5out[i] >> 4));
            put(s5d_nib(s5out[i] & 15));
            i = i + 1;
        }
        put('\n');
        bad = bad | s5d_streamed(mem, n, 1);
        bad = bad | s5d_streamed(mem, n, 7);
        bad = bad | s5d_streamed(mem, n, 64);
        bad = bad | s5d_streamed(mem, n, 65);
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
