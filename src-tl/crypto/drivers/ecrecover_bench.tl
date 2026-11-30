// ecrecover throughput (built from rt.tl sys.tl crypto/keccak.tl
// crypto/keccak_f.tl crypto/secp256k1.tl crypto/ecrecover.tl
// crypto/jit_map.tl crypto/x86_jit.tl crypto/secp256k1_jit.tl
// crypto/drivers/ecrecover_bench.tl):
// stdin holds "hash r s v" lines (tests/crypto/secp256k1/frozen/bench.txt);
// the lines that recover are cycled through ecrecover_address (public key
// recovery plus the keccak address) for N calls (argument 1, default 2000,
// at most 10^9), seven times, and "bench ecrecover <best> <median> /s" is
// printed, in process CPU time (clock_gettime CLOCK_PROCESS_CPUTIME_ID), so
// a loaded host slows it less than wall time would. A second argument "jit"
// runs on secp256k1_jit.tl's generated code ("bench ecrecover-jit ...").

var eb_ts: [u8; 16];
var eb_r: [u64; 7];
var eb_pos: u64;

// Process CPU time in ns; exit 90 when the clock fails.
fn eb_now() -> u64 {
    if syscall6(228, 2, bufaddr(eb_ts), 0, 0, 0, 0) == 0 {
        let s = load64(bufaddr(eb_ts));
        let ns = load64(bufaddr(eb_ts) + 8);
        if s <= 18446744072 && ns < 1000000000 {
            return s * 1000000000 + ns;
        }
    }
    exit(90);
    return 0;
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
    while p < len && (src[p] == ' ' || src[p] == '\t' || src[p] == '\r') fuel MAX_SRC {
        p = p + 1;
    }
    eb_pos = p;
    return 0;
}

// The 32 big-endian bytes at a shifted up a nibble, d (< 16) in the low one.
@span(a, 32) @pre(d < 16)
fn eb_shl4(a: u64, d: u64) -> u64 {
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
fn eb_hex(a: u64) -> u64 {
    eb_skip();
    let i = 0;
    while i < 32 fuel 32 {
        store8(a + i, 0);
        i = i + 1;
    }
    let p = eb_pos;
    let n = 0;
    while p < len && eb_hexv(src[p]) < 16 fuel MAX_SRC {
        let d = eb_hexv(src[p]);
        if n < 64 && d < 16 {
            eb_shl4(a, d);
        }
        if n < 65 {
            n = n + 1;
        }
        p = p + 1;
    }
    eb_pos = p;
    return n != 0 && n <= 64;
}

fn eb_dec() -> u64 {
    eb_skip();
    let p = eb_pos;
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
    eb_pos = p;
    return v;
}

fn eb_eol() -> u64 {
    let p = eb_pos;
    while p < len && src[p] != '\n' fuel MAX_SRC {
        p = p + 1;
    }
    if p < len {
        p = p + 1;
    }
    eb_pos = p;
    return 0;
}

// Sorts eb_r and prints "<best> <median>" as calls per second.
@pre(n <= 1000000000)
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
    let r0 = eb_r[0];
    if r0 < 1 {
        r0 = 1;
    }
    let r3 = eb_r[3];
    if r3 < 1 {
        r3 = 1;
    }
    put_num(n * 1000000000 / r0);
    put(' ');
    put_num(n * 1000000000 / r3);
    return 0;
}

@span(e, 96)
fn eb_load(e: u64) -> u64 {
    let i = 0;
    while i < 96 fuel 96 {
        ec_in[i] = load8(e + i);
        i = i + 1;
    }
    return 0;
}

// The next stdin line into the 97-byte entry at e (hash, r, s, recid): 1
// when it parses and recovers.
@span(e, 104)
fn eb_line(e: u64) -> u64 {
    let k = eb_hex(e) + eb_hex(e + 32) + eb_hex(e + 64);
    let v = eb_dec();
    eb_eol();
    if k == 3 && v < 256 {
        store8(e + 96, v);
        eb_load(e);
        return ecrecover_address(v) == 1;
    }
    return 0;
}

// ecrecover_address on the entry at e; exit 5 when it fails.
@span(e, 104)
fn eb_one(e: u64) -> u64 {
    eb_load(e);
    if ecrecover_address(load8(e + 96)) != 1 {
        exit(5);
    }
    return 0;
}

// Argument i's decimal value (at most 10^9; d when absent).
fn eb_num(i: u64, d: u64) -> u64 {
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
    if n > 1000000000 {
        return 1000000000;
    }
    return n;
}

fn main() -> u64 {
    read_all();
    let n = eb_num(1, 2000);
    let jit = 0;
    if argc() >= 3 {
        let an = sys_argv_raw(2);
        if an > 0 && sys_arg[0] == 'j' {
            jit = secp256k1_use_jit();
        }
    }
    let base = rt_alloc(104 * 4096);
    let cnt = 0;
    let t = 0;
    while eb_pos < len && cnt < 4096 && t < 1000000 fuel 1000000 {
        cnt = cnt + eb_line(base + 104 * cnt);
        t = t + 1;
    }
    if cnt == 0 {
        exit(4);
    }
    let run = 0;
    while run < 7 fuel 7 {
        let t0 = eb_now();
        let i = 0;
        let j = 0;
        while i < n fuel 1000000000 {
            eb_one(base + 104 * j);
            j = j + 1;
            if j >= cnt || j >= 4096 {
                j = 0;
            }
            i = i + 1;
        }
        eb_r[run] = wsub(eb_now(), t0);
        run = run + 1;
    }
    put('b'); put('e'); put('n'); put('c'); put('h'); put(' ');
    put('e'); put('c'); put('r'); put('e'); put('c'); put('o'); put('v'); put('e'); put('r');
    if jit == 1 {
        put('-'); put('j'); put('i'); put('t');
    }
    put(' ');
    eb_report(n);
    put(' '); put('/'); put('s'); put(' ');
    put_num(n);
    put(' '); put('c'); put('a'); put('l'); put('l'); put('s'); put(' ');
    put_num(cnt);
    put(' '); put('k'); put('e'); put('y'); put('s');
    put('\n');
    flush();
    return 0;
}
