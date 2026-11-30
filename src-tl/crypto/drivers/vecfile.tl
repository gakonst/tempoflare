// Self-checking vector files for the crypto drivers (drivers/x25519.tl,
// chacha20poly1305.tl, ripemd160.tl, blake2f.tl, blake3.tl, hmac.tl and
// transcript.tl): one vector per line on stdin, blank-separated
// fields, hex for bytes ("-" for empty), its expected result last; blank
// lines and '#' lines are comments. A driver loops
//     while vf_next() { its_vec(); }
// reading the line's fields with vf_op, vf_get, vf_num, vf_blen and
// vf_isfail, counts each result with vf_check (which prints "MISMATCH line N
// got HEX" on a failure), and ends with vf_done, which prints "NAME: ok /
// total vectors" and returns 1 unless every vector passed. A malformed hex
// or decimal field exits 4. Names vf_.

const VF_NT = 8;
const VF_IMAX = 67108864;      // 4 * MAX_SRC: byte indexes vf_byte takes

// Fields of the current line: src[vf_ts[k]..vf_te[k]), k < VF_NT (empty past
// the line's last field).
@range(MAX_SRC) var vf_ts: [u64; VF_NT];
@range(MAX_SRC) var vf_te: [u64; VF_NT];
@range(MAX_SRC) var vf_pos: u64;
var vf_line: u64;
var vf_ok: u64;
var vf_total: u64;

var vf_m_bad: [u8; 16] = "MISMATCH line ";
var vf_m_got: [u8; 8] = " got ";
var vf_m_vec: [u8; 16] = " vectors";

fn vf_hx(c: u64) -> u64 {
    if c >= '0' && c <= '9' {
        return c - '0';
    }
    if c >= 'a' && c <= 'f' {
        return c - 'a' + 10;
    }
    if c >= 'A' && c <= 'F' {
        return c - 'A' + 10;
    }
    exit(4);
    return 0;
}

fn vf_nib(v: u64) -> u64 {
    if v < 10 {
        return '0' + v;
    }
    return 'a' + v - 10;
}

// The bytes of a NUL-terminated string in a[0..n).
@span(a, n)
fn vf_puts(a: u64, n: u64) -> u64 {
    let i = 0;
    while i < n && load8(a + i) != 0 fuel MAX_SRC {
        put(load8(a + i));
        i = i + 1;
    }
    return 0;
}

// Split src[s..e] on blanks into vf_ts/vf_te (the first VF_NT fields).
@pre(e <= MAX_SRC)
fn vf_split(s: u64, e: u64) -> u64 {
    let k = 0;
    while k < VF_NT fuel VF_NT {
        vf_ts[k] = 0;
        vf_te[k] = 0;
        k = k + 1;
    }
    k = 0;
    let p = s;
    while p < e && k < VF_NT fuel MAX_SRC {
        while p < e && at(p) == ' ' fuel MAX_SRC {
            p = p + 1;
        }
        if p == e {
            break;
        }
        let q = p;
        while q < e && at(q) != ' ' fuel MAX_SRC {
            q = q + 1;
        }
        vf_ts[k] = p;
        vf_te[k] = q;
        k = k + 1;
        p = q;
    }
    return k;
}

// Moves to the next vector line and splits it; 0 at the end of the input.
fn vf_next() -> u64 {
    let it = 0;
    while it < MAX_SRC && vf_pos < len fuel MAX_SRC {
        it = it + 1;
        let s = vf_pos;
        let e = s;
        while e < len && at(e) != '\n' fuel MAX_SRC {
            e = e + 1;
        }
        vf_pos = e;
        if e < len {
            vf_pos = e + 1;
        }
        vf_line = wadd(vf_line, 1);
        if e > s && at(s) != '#' {
            vf_split(s, e);
            return 1;
        }
    }
    return 0;
}

// The first byte of the line (its case letter).
fn vf_op() -> u64 {
    return at(vf_ts[0]);
}

// Byte length of field k's hex ("-" is empty).
@pre(k < VF_NT)
fn vf_blen(k: u64) -> u64 {
    let s = vf_ts[k];
    let e = vf_te[k];
    if e <= s {
        return 0;
    }
    if e - s == 1 && at(s) == '-' {
        return 0;
    }
    return (e - s) / 2;
}

// Byte i of field k's hex, i < vf_blen(k).
@pre(k < VF_NT && i < VF_IMAX)
fn vf_byte(k: u64, i: u64) -> u64 {
    let p = vf_ts[k] + 2 * i;
    return (vf_hx(at(p)) & 15) * 16 + (vf_hx(at(p + 1)) & 15);
}

// m fresh bytes holding field k's bytes from byte off on (zeros past its
// end).
@pre(k < VF_NT && off <= MAX_SRC && m <= MAX_SRC)
@span(return, m)
fn vf_get_at(k: u64, off: u64, m: u64) -> u64 {
    let a = rt_alloc(m);
    let n = vf_blen(k);
    let i = 0;
    while i < m fuel MAX_SRC {
        let b = 0;
        if off + i < n {
            b = vf_byte(k, off + i);
        }
        store8(a + i, b);
        i = i + 1;
    }
    return a;
}

// m fresh bytes holding field k's first m bytes (zeros past its end).
@pre(k < VF_NT && m <= MAX_SRC)
@span(return, m)
fn vf_get(k: u64, m: u64) -> u64 {
    return vf_get_at(k, 0, m);
}

// Field k's bytes from j0 on as a decimal number (at most 17 digits).
@pre(k < VF_NT && j0 <= 17)
fn vf_num_from(k: u64, j0: u64) -> u64 {
    let v = 0;
    let p = vf_ts[k] + j0;
    let e = vf_te[k];
    let j = 0;
    while j < 17 && p < e && v < 100000000000000000 fuel 17 {
        j = j + 1;
        let c = at(p);
        if c < '0' || c > '9' {
            exit(4);
            return 0;
        }
        v = v * 10 + (c - '0');
        p = p + 1;
    }
    return v;
}

// Field k as a decimal number (at most 17 digits).
@pre(k < VF_NT)
fn vf_num(k: u64) -> u64 {
    return vf_num_from(k, 0);
}

// 1 when field k is the word "fail".
@pre(k < VF_NT)
fn vf_isfail(k: u64) -> u64 {
    let s = vf_ts[k];
    return vf_te[k] == s + 4 && at(s) == 'f' && at(s + 1) == 'a';
}

// 1 when field k's bytes from byte off on start with the n bytes at a.
@pre(k < VF_NT && off <= MAX_SRC)
@span(a, n)
fn vf_eq_at(a: u64, n: u64, k: u64, off: u64) -> u64 {
    let i = 0;
    while i < n && i < MAX_SRC fuel MAX_SRC {
        if load8(a + i) != vf_byte(k, off + i) {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

// 1 when field k holds exactly the n bytes at a.
@pre(k < VF_NT)
@span(a, n)
fn vf_eq(a: u64, n: u64, k: u64) -> u64 {
    return vf_blen(k) == n && vf_eq_at(a, n, k, 0);
}

@span(a, n)
fn vf_puthex(a: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel MAX_SRC {
        put(vf_nib(load8(a + i) >> 4));
        put(vf_nib(load8(a + i) & 15));
        i = i + 1;
    }
    return 0;
}

// Counts one vector; prints the line number and the n bytes at a on a
// mismatch.
@span(a, n)
fn vf_check(good: u64, a: u64, n: u64) -> u64 {
    vf_total = wadd(vf_total, 1);
    if good == 1 {
        vf_ok = wadd(vf_ok, 1);
        return 0;
    }
    vf_puts(bufaddr(vf_m_bad), 16);
    put_num(vf_line);
    vf_puts(bufaddr(vf_m_got), 8);
    vf_puthex(a, n);
    put('\n');
    return 0;
}

// Prints "NAME: ok / total vectors" (name: n bytes, NUL-terminated); 1
// unless every vector passed.
@span(name, n)
fn vf_done(name: u64, n: u64) -> u64 {
    vf_puts(name, n);
    put(':');
    put(' ');
    put_num(vf_ok);
    put(' ');
    put('/');
    put(' ');
    put_num(vf_total);
    vf_puts(bufaddr(vf_m_vec), 16);
    put('\n');
    flush();
    if vf_ok != vf_total || vf_total == 0 {
        return 1;
    }
    return 0;
}
