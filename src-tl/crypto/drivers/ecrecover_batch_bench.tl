// Batched ecrecover (crypto/secp256k1.tl ec_recover_batch) against
// ec_recover, and its speed. Built from rt.tl sys.tl crypto/keccak.tl
// crypto/keccak_f.tl crypto/secp256k1.tl crypto/ecrecover.tl
// crypto/jit_map.tl crypto/x86_jit.tl crypto/secp256k1_jit.tl
// crypto/drivers/ecrecover_batch_bench.tl. stdin holds "hash r s v" lines
// (tests/crypto/secp256k1/frozen/bench.txt). First every line, and a copy
// with r, s or v spoiled in every third entry, goes through batches of
// 1..EB_MAX entries and must give ec_recover's result entry by entry
// (exit 3 otherwise). Then N recoveries (argument 1, default 4096, 1 to
// 10^8) are timed seven times, one at a time (ec_recover) and in batches
// of 16, 64 and 256, and "batch <size> <best ns> <median ns> ns/recovery"
// printed in process CPU time; argument 2 "jit" runs on secp256k1_jit.tl's
// code.
// Argument 2 "cmp": every stdin line (any count up to the input limit) in
// batches of 256, 8, 13, 64, 1, 3, 10, 27, ... through ec_recover_batch on
// the IFMA engine (when the CPU has it) and again with ecb_vec_off, which must
// agree byte for byte (ok, EIP-2 flag, X || Y); prints "cmp <lines>
// <mismatches> vec <lanes> fb <lanes handed back>", exit 3 on a mismatch.

const BB_TAB = 425984;   // 4096 entries of 104 bytes (2048 lines and their spoiled copies)
const BB_REFS = 294912;  // per entry: 1 ok, then X || Y (72 bytes)

var bb_ts: [u8; 16];
var bb_r: [u64; 7];
var bb_pos: u64;

// Process CPU time in ns; exit 90 when the clock fails.
fn bb_now() -> u64 {
    if syscall6(228, 2, bufaddr(bb_ts), 0, 0, 0, 0) == 0 {
        let s = load64(bufaddr(bb_ts));
        let ns = load64(bufaddr(bb_ts) + 8);
        if s <= 18446744072 && ns < 1000000000 {
            return s * 1000000000 + ns;
        }
    }
    exit(90);
    return 0;
}

fn bb_hexv(c: u64) -> u64 {
    if c >= '0' && c <= '9' {
        return c - '0';
    }
    if c >= 'a' && c <= 'f' {
        return c - 'a' + 10;
    }
    if c >= 'A' && c <= 'F' {
        return c - 'A' + 10;
    }
    return 16;
}

fn bb_skip() -> u64 {
    let p = bb_pos;
    while p < len && (src[p] == ' ' || src[p] == '\t' || src[p] == '\r') fuel MAX_SRC {
        p = p + 1;
    }
    bb_pos = p;
    return 0;
}

// The 32 big-endian bytes at a shifted up a nibble, d (< 16) in the low one.
@span(a, 32) @pre(d < 16)
fn bb_shl4(a: u64, d: u64) -> u64 {
    let i = 0;
    while i < 31 fuel 31 {
        store8(a + i, ((load8(a + i) << 4) & 255) | (load8(a + i + 1) >> 4));
        i = i + 1;
    }
    store8(a + 31, ((load8(a + 31) << 4) & 255) | d);
    return 0;
}

// Hex token (<= 64 digits) -> 32 big-endian bytes at a; 0 when malformed.
@span(a, 32)
fn bb_hex(a: u64) -> u64 {
    bb_skip();
    let i = 0;
    while i < 32 fuel 32 {
        store8(a + i, 0);
        i = i + 1;
    }
    let p = bb_pos;
    let n = 0;
    while p < len && bb_hexv(src[p]) < 16 fuel MAX_SRC {
        let d = bb_hexv(src[p]);
        if n < 64 && d < 16 {
            bb_shl4(a, d);
        }
        if n < 65 {
            n = n + 1;
        }
        p = p + 1;
    }
    bb_pos = p;
    return n != 0 && n <= 64;
}

fn bb_dec() -> u64 {
    bb_skip();
    let p = bb_pos;
    let v = 0;
    let go = 1;
    let n = 0;
    while go == 1 && n < 20 && p < len fuel 20 {
        let c = src[p];
        if c >= '0' && c <= '9' {
            v = wadd(wmul(v, 10), c - '0');
            p = p + 1;
        } else {
            go = 0;
        }
        n = n + 1;
    }
    bb_pos = p;
    return v;
}

fn bb_eol() -> u64 {
    let p = bb_pos;
    while p < len && src[p] != '\n' fuel MAX_SRC {
        p = p + 1;
    }
    if p < len {
        p = p + 1;
    }
    bb_pos = p;
    return 0;
}

// The next stdin line into the 97-byte entry at e (hash, r, s, recid with
// v = 27 / 28 taken as 0 / 1): 1 when it parses.
@span(e, 104)
fn bb_line(e: u64) -> u64 {
    let k = bb_hex(e) + bb_hex(e + 32) + bb_hex(e + 64);
    let v = bb_dec();
    bb_eol();
    if k != 3 {
        return 0;
    }
    if v >= 27 {
        v = v - 27;
    }
    store8(e + 96, v & 255);
    return 1;
}

// ec_recover on the 97-byte entry at e (hash, r, s, recid): 1 ok.
@span(e, 97)
fn bb_one(e: u64) -> u64 {
    sk_init();
    let i = 0;
    while i < 96 fuel 96 {
        ec_in[i] = load8(e + i);
        i = i + 1;
    }
    sk_load_be(EC_Z, 0);
    sk_load_be(EC_R, 32);
    sk_load_be(EC_S, 64);
    return ec_recover(load8(e + 96));
}

// Entry j's batch slot i = the 97 bytes at e.
@span(e, 97) @pre(i < EB_MAX)
fn bb_put(i: u64, e: u64) -> u64 {
    let k = 0;
    while k < 97 fuel 97 {
        ecb_in[97 * i + k] = load8(e + k);
        k = k + 1;
    }
    return 0;
}

// Checks entries [0, cnt) of the table at base in batches of size b
// against the references at ref: mismatches.
@span(base, BB_TAB, ref, BB_REFS) @pre(cnt <= 4096 && b >= 1 && b <= EB_MAX)
fn bb_check(base: u64, ref: u64, cnt: u64, b: u64) -> u64 {
    let bad = 0;
    let j = 0;
    let t = 0;
    while j < cnt && t < 4096 fuel 4096 {
        let m = cnt - j;
        if m > b {
            m = b;
        }
        let i = 0;
        while i < m && i < EB_MAX fuel EB_MAX {
            let x = j + i;
            if x < 4096 {
                bb_put(i, base + 104 * x);
            }
            i = i + 1;
        }
        ec_recover_batch(m);
        i = 0;
        while i < m && i < EB_MAX fuel EB_MAX {
            let x = j + i;
            if x < 4096 {
                bad = wadd(bad, bb_cmp_ref(ref + 72 * x, i));
            }
            i = i + 1;
        }
        j = j + m;
        t = t + 1;
    }
    return bad;
}

// 1 when batch slot i's result differs from the reference at r.
@span(r, 72) @pre(i < EB_MAX)
fn bb_cmp_ref(r: u64, i: u64) -> u64 {
    if ecb_ok[i] != load8(r) {
        return 1;
    }
    if ecb_ok[i] == 1 {
        let k = 0;
        while k < 64 fuel 64 {
            if ecb_out[64 * i + k] != load8(r + 8 + k) {
                return 1;
            }
            k = k + 1;
        }
    }
    return 0;
}

// The reference of every entry [0, cnt) of the table at base, one at a
// time (ec_recover), at ref.
@span(base, BB_TAB, ref, BB_REFS) @pre(cnt <= 4096)
fn bb_refs(base: u64, ref: u64, cnt: u64) -> u64 {
    let j = 0;
    while j < cnt fuel 4096 {
        bb_ref1(base + 104 * j, ref + 72 * j);
        j = j + 1;
    }
    return 0;
}

@span(e, 104, r, 72)
fn bb_ref1(e: u64, r: u64) -> u64 {
    let ok = bb_one(e);
    store8(r, ok & 255);
    sk_store_be(EC_QX, 0);
    sk_store_be(EC_QY, 32);
    let k = 0;
    while k < 64 fuel 64 {
        store8(r + 8 + k, ec_out[k]);
        k = k + 1;
    }
    return 0;
}

@pre(n >= 1)
fn bb_report(b: u64, n: u64) -> u64 {
    let a = 0;
    while a < 7 fuel 7 {
        let c = a + 1;
        while c < 7 fuel 7 {
            if bb_r[c] < bb_r[a] {
                let x = bb_r[a];
                bb_r[a] = bb_r[c];
                bb_r[c] = x;
            }
            c = c + 1;
        }
        a = a + 1;
    }
    put('b'); put('a'); put('t'); put('c'); put('h'); put(' ');
    put_num(b);
    put(' ');
    put_num(bb_r[0] / n);
    put(' ');
    put_num(bb_r[3] / n);
    put(' '); put('n'); put('s'); put('\n');
    return 0;
}

var bb_save: [u8; 24576];
fn bb_size(q: u64) -> u64 {
    let r = q % 8;
    if r == 0 {
        return 256;
    }
    if r == 1 {
        return 8;
    }
    if r == 2 {
        return 13;
    }
    if r == 3 {
        return 64;
    }
    if r == 4 {
        return 1;
    }
    if r == 5 {
        return 3;
    }
    if r == 6 {
        return 10;
    }
    return 27;
}

// ec_recover_batch(m) with the engine, then without: mismatches.
@pre(m <= EB_MAX)
fn bb_cmp1(m: u64) -> u64 {
    ecb_vec_off = 0;
    ec_recover_batch(m);
    let i = 0;
    while i < m && i < EB_MAX fuel EB_MAX {
        bb_save[96 * i] = ecb_ok[i] & 255;
        bb_save[96 * i + 1] = ecb_lows[i] & 255;
        let k = 0;
        while k < 64 fuel 64 {
            bb_save[96 * i + 8 + k] = ecb_out[64 * i + k];
            k = k + 1;
        }
        i = i + 1;
    }
    ecb_vec_off = 1;
    ec_recover_batch(m);
    ecb_vec_off = 0;
    let bad = 0;
    i = 0;
    while i < m && i < EB_MAX fuel EB_MAX {
        let d = 0;
        if bb_save[96 * i] != ecb_ok[i] || bb_save[96 * i + 1] != ecb_lows[i] {
            d = 1;
        }
        if ecb_ok[i] == 1 {
            let k = 0;
            while k < 64 fuel 64 {
                if bb_save[96 * i + 8 + k] != ecb_out[64 * i + k] {
                    d = 1;
                }
                k = k + 1;
            }
        }
        bad = wadd(bad, d);
        i = i + 1;
    }
    return bad;
}

fn bb_cmp() -> u64 {
    let e = rt_alloc(104);
    let lines = 0;
    let bad = 0;
    let m = 0;
    let q = 0;
    let t = 0;
    while bb_pos < len && t < 100000000 fuel 100000000 {
        if bb_line(e) == 1 {
            if m < EB_MAX {
                bb_put(m, e);
                m = m + 1;
            }
            lines = wadd(lines, 1);
            if m >= bb_size(q) {
                bad = wadd(bad, bb_cmp1(m));
                m = 0;
                q = wadd(q, 1);
            }
        }
        t = t + 1;
    }
    if m > 0 {
        bad = wadd(bad, bb_cmp1(m));
    }
    put('c'); put('m'); put('p'); put(' ');
    put_num(lines);
    put(' ');
    put_num(bad);
    put(' '); put('v'); put('e'); put('c'); put(' ');
    put_num(ecb_nvec);
    put(' '); put('f'); put('b'); put(' ');
    put_num(ecb_nfb);
    put('\n');
    flush();
    if bad != 0 {
        exit(3);
    }
    return 0;
}

// Argument i's decimal value, 1 to 10^8 (d when absent).
fn bb_num(i: u64, d: u64) -> u64 {
    if argc() <= i {
        return d;
    }
    let an = sys_argv_raw(i);
    let n = 0;
    let j = 0;
    let go = 1;
    while go == 1 && j < an && j < 24 fuel 24 {
        let c = sys_arg[j];
        if c >= '0' && c <= '9' {
            n = wadd(wmul(n, 10), c - '0');
        } else {
            go = 0;
        }
        j = j + 1;
    }
    if n > 100000000 {
        return 100000000;
    }
    if n < 1 {
        return 1;
    }
    return n;
}

// The spoiled copy of entry j (the 97 bytes at s) at d: every third
// entry's r, s or v changed.
@span(d, 104, s, 104)
fn bb_spoil(d: u64, s: u64, j: u64) -> u64 {
    let k = 0;
    while k < 97 fuel 97 {
        store8(d + k, load8(s + k));
        k = k + 1;
    }
    if j % 3 == 0 {
        let w = (j / 3) % 4;
        if w == 0 {
            store8(d + 40, load8(d + 40) ^ 1);
        } else if w == 1 {
            store8(d + 64, 255);
        } else if w == 2 {
            store8(d + 96, 2);
        } else {
            let q = 0;
            while q < 32 fuel 32 {
                store8(d + 32 + q, 0);
                q = q + 1;
            }
        }
    }
    return 0;
}

fn main() -> u64 {
    read_all();
    let n = bb_num(1, 4096);
    if argc() >= 3 {
        let an = sys_argv_raw(2);
        let c = 0;
        if an > 0 {
            c = sys_arg[0];
        }
        if c == 'j' || c == 'c' {
            secp256k1_use_jit();
        }
        if c == 'c' {
            return bb_cmp();
        }
    }
    sk_init();
    let base = rt_alloc(BB_TAB);
    let ref = rt_alloc(BB_REFS);
    let cnt = 0;
    let t = 0;
    while bb_pos < len && cnt < 2048 && t < 1000000 fuel 1000000 {
        cnt = cnt + bb_line(base + 104 * cnt);
        t = t + 1;
    }
    if cnt == 0 {
        exit(4);
        return 4;
    }
    let j = 0;
    while j < cnt fuel 2048 {
        bb_spoil(base + 104 * (cnt + j), base + 104 * j, j);
        j = j + 1;
    }
    let tot = 2 * cnt;
    bb_refs(base, ref, tot);
    let bad = 0;
    let e2 = 0;
    while e2 <= 8 fuel 9 {
        bad = wadd(bad, bb_check(base, ref, tot, 1 << e2));
        e2 = e2 + 1;
    }
    bad = wadd(bad, bb_check(base, ref, tot, 7));
    bad = wadd(bad, bb_check(base, ref, tot, 100));
    put('c'); put('h'); put('e'); put('c'); put('k'); put(' ');
    put_num(tot);
    put(' ');
    put_num(bad);
    put(' '); put('v'); put('e'); put('c'); put(' ');
    put_num(ecb_nvec);
    put(' '); put('f'); put('b'); put(' ');
    put_num(ecb_nfb);
    put('\n');
    if bad != 0 {
        flush();
        exit(3);
    }
    // timing: one at a time, then batches
    let run = 0;
    while run < 7 fuel 7 {
        let t0 = bb_now();
        let i = 0;
        while i < n fuel 100000000 {
            if bb_one(base + 104 * (i % cnt)) != 1 {
                exit(5);
            }
            i = i + 1;
        }
        bb_r[run] = wsub(bb_now(), t0);
        run = run + 1;
    }
    bb_report(0, n);
    e2 = 0;
    while e2 <= 8 fuel 9 {
        let b = 1 << e2;
        if b == 1 || b == 8 || b == 16 || b == 64 || b == 256 {
            run = 0;
            while run < 7 fuel 7 {
                let t0 = bb_now();
                let i = 0;
                let s = 0;
                while i < n && s < 100000000 fuel 100000000 {
                    let k = 0;
                    while k < b && k < EB_MAX fuel EB_MAX {
                        bb_put(k, base + 104 * ((i + k) % cnt));
                        k = k + 1;
                    }
                    if ec_recover_batch(b) != b {
                        exit(6);
                    }
                    i = i + b;
                    s = s + 1;
                }
                bb_r[run] = wsub(bb_now(), t0);
                run = run + 1;
            }
            bb_report(b, n);
        }
        e2 = e2 + 1;
    }
    flush();
    return 0;
}
