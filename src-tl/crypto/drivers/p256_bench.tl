// P-256 verification throughput (built from rt.tl crypto/sha256.tl
// crypto/p256.tl crypto/drivers/p256_bench.tl): stdin holds the p256 driver's
// "P hash r s x y expected" lines (tests/crypto/p256/frozen/bench.txt);
// the valid ones (expected 0, p256_verify agrees) are cycled through
// p256_verify (Tempo's rule: low s, then ECDSA) for N calls (an "N <calls>"
// line, default 2000), seven times, and "bench p256verify <mode> <best> <median>
// /s" is printed, in process CPU time (clock_gettime
// CLOCK_PROCESS_CPUTIME_ID), for two modes: distinct-keys (p256.tl's key
// cache off, so every call pays the full scalar multiplication) and
// repeated-keys (the cache on: the file's 10 keys stay cached).

var eb_ts: [u8; 16];
var eb_r: [u64; 7];
@range(MAX_SRC) var eb_pos: u64;

fn eb_now() -> u64 {
    if syscall6(228, 2, bufaddr(eb_ts), 0, 0, 0, 0) != 0 {
        exit(90);
    }
    let p = bufaddr(eb_ts);
    return wadd(wmul(load64(p), 1000000000), load64(p + 8));
}

fn eb_hexv(c: u64) -> u64 {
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

fn eb_skip() -> u64 {
    let p = eb_pos;
    while p < len && (src[p] == ' ' || src[p] == '	' || src[p] == '
') fuel MAX_SRC {
        p = p + 1;
    }
    eb_pos = p;
    return 0;
}

// Hex token (<= 64 digits) -> 32 big-endian bytes at a; 0 when malformed.
@span(a, 32)
fn eb_hex(a: u64) -> u64 {
    eb_skip();
    let p = eb_pos;
    let s = p;
    while p < len && eb_hexv(src[p]) < 16 fuel MAX_SRC {
        p = p + 1;
    }
    eb_pos = p;
    let n = 0;
    if p > s {
        n = p - s;
    }
    if n == 0 || n > 64 {
        return 0;
    }
    let i = 0;
    while i < 32 fuel 32 {
        store8(a + i, 0);
        i = i + 1;
    }
    i = 0;
    let m = n - 1;
    while i <= m && i < 64 fuel 64 {
        let q = m - i;
        let k = s + i;
        if q < 64 && k < len {
            let o = 31 - q / 2;
            store8(a + o, (load8(a + o) | ((eb_hexv(src[k]) & 15) << (4 * (q % 2)))) & 255);
        }
        i = i + 1;
    }
    return 1;
}

fn eb_dec() -> u64 {
    eb_skip();
    let p = eb_pos;
    let v = 0;
    let n = 0;
    let go = 1;
    while n < 20 fuel 20 {
        n = n + 1;
        if go == 1 && p < len && src[p] >= '0' && src[p] <= '9' {
            v = wadd(wmul(v, 10), src[p] & 15);
            p = p + 1;
        } else {
            go = 0;
        }
    }
    eb_pos = p;
    return v;
}

fn eb_eol() -> u64 {
    let p = eb_pos;
    while p < len && src[p] != '
' fuel MAX_SRC {
        p = p + 1;
    }
    if p < len {
        p = p + 1;
    }
    eb_pos = p;
    return 0;
}

// Sorts eb_r and prints "<label> <best> <median>" as calls per second.
fn eb_report(n: u64) -> u64 {
    let a = 0;
    while a < 7 fuel 7 {
        let b = a + 1;
        while b < 7 fuel 7 {
            if eb_r[b] < eb_r[a] {
                let x = eb_r[a];
                eb_r[a] = eb_r[b];
                eb_r[b] = x;
            }
            b = b + 1;
        }
        a = a + 1;
    }
    let b0 = eb_r[0];
    let b3 = eb_r[3];
    if b0 == 0 || b3 == 0 {
        exit(91);
    }
    put_num(wmul(n, 1000000000) / b0);
    put(' ');
    put_num(wmul(n, 1000000000) / b3);
    return 0;
}

// The first cnt of the 4096 160-byte signature records at base, cycled
// through p256_verify for n calls, seven times.
@span(base, 655360)
fn pb_runs(base: u64, n: u64, cnt: u64) -> u64 {
    let run = 0;
    while run < 7 fuel 7 {
        let t0 = eb_now();
        let i = 0;
        let j = 0;
        while i < n && i < 1000000000 fuel 1000000000 {
            if j >= 4096 {
                exit(5);
            }
            let e = base + 160 * j;
            if p256_verify(e, e + 32, e + 64, e + 96, e + 128) != 0 {
                exit(5);
            }
            j = j + 1;
            if j == cnt {
                j = 0;
            }
            i = i + 1;
        }
        eb_r[run] = wsub(eb_now(), t0);
        run = run + 1;
    }
    return 0;
}

var pb_l0: [u8; 48] = "bench p256verify distinct-keys ";
var pb_l1: [u8; 48] = "bench p256verify repeated-keys ";

fn pb_line(n: u64, cnt: u64, cached: u64) -> u64 {
    let i = 0;
    while i < 31 fuel 31 {
        if cached == 1 {
            put(pb_l1[i]);
        } else {
            put(pb_l0[i]);
        }
        i = i + 1;
    }
    eb_report(n);
    put(' '); put('/'); put('s'); put(' ');
    put_num(n);
    put(' '); put('c'); put('a'); put('l'); put('l'); put('s'); put(' ');
    put_num(cnt);
    put(' '); put('s'); put('i'); put('g'); put('s');
    put('\n');
    return 0;
}

fn main() -> u64 {
    read_all();
    let n = 2000;
    let base = rt_alloc(655360);
    let cnt = 0;
    let it = 0;
    while it < MAX_SRC && eb_pos < len && cnt < 4096 fuel MAX_SRC {
        it = it + 1;
        let e = base + 160 * cnt;
        eb_skip();
        let c = 0;
        if eb_pos < len {
            c = src[eb_pos];
            eb_pos = eb_pos + 1;
        }
        if c == 'N' {
            n = eb_dec();
        }
        if c == 'P' {
            let k = eb_hex(e) + eb_hex(e + 32) + eb_hex(e + 64) + eb_hex(e + 96) + eb_hex(e + 128);
            let x = eb_dec();
            if k == 5 && x == 0 {
                if p256_verify(e, e + 32, e + 64, e + 96, e + 128) == 0 {
                    cnt = cnt + 1;
                }
            }
        }
        eb_eol();
    }
    if cnt == 0 {
        exit(4);
    }
    // distinct keys first (the key cache off: every call takes the full
    // ~256-doubling path), then the same signatures with the cache on (each
    // key's tables are built on its second call, before the timed runs).
    p6_cache_off = 1;
    pb_runs(base, n, cnt);
    pb_line(n, cnt, 0);
    p6_cache_off = 0;
    pb_runs(base, n, cnt);
    pb_runs(base, n, cnt);
    pb_line(n, cnt, 1);
    flush();
    return 0;
}
