// Test driver for src-tl/crypto/ed25519.tl, linked by src-tl/tests/
// crypto_ed25519.tl (crypto_ed25519.files). One case per line on stdin (hex,
// '-' for an empty message):
//   p SK            prints PK
//   s SK MSG        prints PK SIG, and checks the signature verifies
//   v PK SIG MSG    prints ok or bad
//   n PK SIG NS MSG prints ok or bad for commonware's union_unique(NS, MSG)
//   m SK NS MSG     prints the ed25519_sign_ns signature, checked by
//                   ed25519_verify_ns
// A self-check failure prints MISMATCH and exits 1; a malformed line exits 4
// (bad hex), 5 (unknown case) or 6 (a field too long for its buffer).

var edd_bad: u64;
@range(MAX_SRC) var edd_pos: u64;

fn edd_hx(c: u64) -> u64 {
    if c >= '0' && c <= '9' {
        return c - '0';
    }
    if c >= 'a' && c <= 'f' {
        return c - 'a' + 10;
    }
    exit(4);
    return 0;
}

fn edd_nib(v: u64) -> u64 {
    if v < 10 {
        return '0' + v;
    }
    return 'a' + v - 10;
}

// Decodes the next space-separated hex field of src at edd_pos into
// mem[0..cap); returns its byte count.
@span(mem, cap)
fn edd_field(mem: u64, cap: u64) -> u64 {
    let p = edd_pos;
    while p < len && at(p) == ' ' fuel MAX_SRC {
        p = p + 1;
    }
    if p < len && at(p) == '-' {
        edd_pos = p + 1;
        return 0;
    }
    let n = 0;
    while n < MAX_SRC && p + 1 < len && at(p) != ' ' && at(p) != '\n' fuel MAX_SRC {
        if n >= cap {
            exit(6);
        }
        store8(mem + n, (edd_hx(at(p)) & 15) * 16 + (edd_hx(at(p + 1)) & 15));
        n = n + 1;
        p = p + 2;
    }
    edd_pos = p;
    return n;
}

@span(mem, n)
fn edd_hex(mem: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel MAX_SRC {
        put(edd_nib(load8(mem + i) >> 4));
        put(edd_nib(load8(mem + i) & 15));
        i = i + 1;
    }
    return 0;
}

fn edd_verdict(r: u64) -> u64 {
    if r == 0 {
        put('o'); put('k');
    } else {
        put('b'); put('a'); put('d');
    }
    put('\n');
    return 0;
}

fn ed25519_drv_main() -> u64 {
    let a = rt_alloc(64);
    let b = rt_alloc(64);
    let c = rt_alloc(64);
    let ns = rt_alloc(MAX_SRC);
    let msg = rt_alloc(MAX_SRC);
    read_all();
    edd_pos = 0;
    let it = 0;
    while it < MAX_SRC && edd_pos < len fuel MAX_SRC {
        it = it + 1;
        let op = at(edd_pos);
        edd_pos = edd_pos + 1;
        if op == 'p' {
            edd_field(a, 64);
            ed25519_pubkey(a, b);
            edd_hex(b, 32);
            put('\n');
        } else if op == 's' {
            edd_field(a, 64);
            let n = edd_field(msg, MAX_SRC);
            ed25519_sign(a, msg, n, c);
            ed25519_pubkey(a, b);
            edd_hex(b, 32);
            put(' ');
            edd_hex(c, 64);
            put('\n');
            if ed25519_verify(b, msg, n, c) != 0 {
                edd_bad = 1;
            }
        } else if op == 'v' {
            let pn = edd_field(a, 64);
            let sn = edd_field(b, 64);
            let n = edd_field(msg, MAX_SRC);
            if pn != 32 || sn != 64 {
                edd_verdict(2);
            } else {
                edd_verdict(ed25519_verify(a, msg, n, b));
            }
        } else if op == 'n' {
            edd_field(a, 64);
            edd_field(b, 64);
            let nn = edd_field(ns, MAX_SRC);
            let n = edd_field(msg, MAX_SRC);
            edd_verdict(ed25519_verify_ns(a, ns, nn, msg, n, b));
        } else if op == 'm' {
            edd_field(a, 64);
            let nn = edd_field(ns, MAX_SRC);
            let n = edd_field(msg, MAX_SRC);
            ed25519_sign_ns(a, ns, nn, msg, n, c);
            edd_hex(c, 64);
            put('\n');
            ed25519_pubkey(a, b);
            if ed25519_verify_ns(b, ns, nn, msg, n, c) != 0 {
                edd_bad = 1;
            }
        } else {
            exit(5);
        }
        let p = edd_pos;
        while p < len && at(p) != '\n' fuel MAX_SRC {
            p = p + 1;
        }
        edd_pos = p;
        if p < len {
            edd_pos = p + 1;
        }
    }
    if edd_bad != 0 {
        put('M'); put('I'); put('S'); put('M'); put('A'); put('T'); put('C'); put('H'); put('\n');
        flush();
        return 1;
    }
    flush();
    return 0;
}
