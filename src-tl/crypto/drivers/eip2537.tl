// EIP-2537 / hash_to_G2 test driver (no Python): reads a vector file on
// stdin and checks every record.
//   OP, FILE.json   OP = the precompile, 11..17 (0x0b..0x11): the
//       EIP-2537 / go-ethereum JSON test format, a list of objects with
//       "Input" (hex), "Name" and either "Expected" (hex output) or
//       "ExpectedError" (the call must fail).
//   0, rfc9380_g2.txt   RFC 9380 J.10.1: a "dst DST" line, then
//       per message "msg P.x0 P.x1 P.y0 P.y1 u0.0 u0.1 u1.0 u1.1 Q0.x0 Q0.x1
//       Q0.y0 Q0.y1 Q1.x0 Q1.x1 Q1.y0 Q1.y1" (msg "-" is empty): checks
//       hash_to_G2(msg) = P and map_to_curve(u_i) = Q_i before cofactor
//       clearing (three records per line).
// Prints "fail <record> <op> <err> <name>" per mismatch and
// "pass <n> fail <m>"; exits 1 on a failure. Inputs up to 16 MiB
// (tests/crypto/eip2537/run.sh pipes the .json.gz sets through gzip -dc).
// The entry is eip2537_drv_main. Its first input line is OP (run.sh pipes
// it before the file); src-tl/tests/crypto_eip2537.tl sets dv_op instead
// and passes the file alone.

const DV_IN = 1048576;
const DV_EXP = 4096;

var dv_op: u64;
var dv_pass: u64;
var dv_fail: u64;
var dv_rec: u64;
var dv_inb: [u8; 1048576];   // DV_IN: the call's input (JSON) or message (RFC)
var dv_expb: [u8; 4096];     // DV_EXP: the expected output
var dv_dstb: [u8; 256];      // the RFC DST
var dv_outb: [u8; 4096];
@range(MAX_SRC) var dv_name: u64;
var dv_nlen: u64;

// The hex digits src[s..e) as bytes at a (room for cap); returns the byte
// count.
@span(a, cap)
fn dv_hex(a: u64, s: u64, e: u64, cap: u64) -> u64 {
    let m = 0;
    if e > s {
        m = (e - s) / 2;
    }
    if m > cap {
        exit(5);
    }
    let n = 0;
    while n < m && n < cap && n < MAX_SRC fuel MAX_SRC {
        let i = wadd(s, 2 * n);
        store8(a + n, (hexval(at(i)) * 16 + hexval(at(wadd(i, 1)))) & 255);
        n = n + 1;
    }
    return n;
}

// A hex field element token s..e as a 64-byte big-endian Fp at a (the
// last 128 digits, two per byte from the end; an odd first digit alone).
@span(a, 64)
fn dv_fp64(a: u64, s: u64, e: u64) -> u64 {
    let i = 0;
    while i < 64 fuel 64 {
        store8(a + i, 0);
        i = i + 1;
    }
    let nd = 0;
    if e > s {
        nd = e - s;
    }
    let m = 0;
    while m < 64 && 2 * m < nd fuel 64 {
        // the digits at e - 1 - 2m (>= s) and, when also >= s, the one before
        let lo = wsub(e, 1 + 2 * m);
        let v = hexval(at(lo));
        if 2 * m + 1 < nd {
            v = v + 16 * hexval(at(wsub(lo, 1)));
        }
        store8(a + 63 - m, v & 255);
        m = m + 1;
    }
    return 0;
}

@span(a, n, b, n)
fn dv_same(a: u64, b: u64, n: u64) -> u64 {
    let i = 0;
    while i < n && i < 1048576 fuel 1048576 {
        if load8(a + i) != load8(b + i) {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

@slots(fe, a)
@span(addr, 256)
@pre(a < BFP_NS4)
fn dv_g2_out(addr: u64, a: u64) -> u64 {
    let i = 0;
    while i < 4 fuel 4 {
        ep_fp_out(addr + 64 * i, a + i);
        i = i + 1;
    }
    return 0;
}

fn dv_result(good: u64, op: u64) -> u64 {
    if good == 1 {
        dv_pass = wadd(dv_pass, 1);
    } else {
        dv_fail = wadd(dv_fail, 1);
        put('f'); put('a'); put('i'); put('l'); put(' ');
        put_num(dv_rec);
        put(' ');
        put_num(op);
        put(' ');
        put_num(ep_err);
        put(' ');
        let i = 0;
        while i < dv_nlen && i < 4096 fuel 4096 {
            put(at(dv_name + i));
            i = i + 1;
        }
        put(10);
        flush();
    }
    dv_rec = wadd(dv_rec, 1);
    return 0;
}

// ---- JSON: strings are "..." without escapes; a string followed by ':' is
// a key. Each object's Input / Expected / ExpectedError / Name are taken,
// other values skipped; the record runs at its closing brace. Every step
// moves i forward, so the steps are at most len.
fn dv_json(start: u64) -> u64 {
    let key = 0;
    let have_in = 0;
    let ok = 0;
    let n1 = 0;
    let n2 = 0;
    let i = start;
    let it = 0;
    while it < MAX_SRC && i < len fuel MAX_SRC {
        it = it + 1;
        let c = src[i];
        if c == '{' {
            have_in = 0;
            ok = 0;
            n2 = 0;
            dv_nlen = 0;
            key = 0;
            i = i + 1;
        } else if c == '}' {
            if have_in == 1 && n1 <= DV_IN {
                let r = bls2537_call(dv_op, bufaddr(dv_inb), n1, bufaddr(dv_outb));
                let good = 0;
                if ok == 1 {
                    if r == n2 && n2 <= DV_EXP && dv_same(bufaddr(dv_outb), bufaddr(dv_expb), n2) == 1 {
                        good = 1;
                    }
                } else {
                    if r == 0 && ep_err != 0 {
                        good = 1;
                    }
                }
                dv_result(good, dv_op);
            }
            have_in = 0;
            i = i + 1;
        } else if c != '"' {
            i = i + 1;
        } else {
            let s = i + 1;
            let e = s;
            while e < len && src[e] != '"' fuel MAX_SRC {
                e = e + 1;
            }
            i = e + 1;
            let kl = 0;
            if e >= s {
                kl = e - s;
            }
            let j = i;
            let jn = 0;
            while jn < 64 && j < len && (src[j] == ' ' || src[j] == 10 || src[j] == 13 || src[j] == 9) fuel 64 {
                j = j + 1;
                jn = jn + 1;
            }
            if j < len && src[j] == ':' {
                // key: 1 Input, 2 Expected, 3 ExpectedError, 4 Name
                key = 0;
                if kl == 5 && at(s) == 'I' {
                    key = 1;
                }
                if kl == 8 && at(s) == 'E' {
                    key = 2;
                }
                if kl == 13 && at(s) == 'E' {
                    key = 3;
                }
                if kl == 4 && at(s) == 'N' {
                    key = 4;
                }
                i = j + 1;
            } else {
                if key == 1 {
                    n1 = dv_hex(bufaddr(dv_inb), s, e, DV_IN);
                    have_in = 1;
                }
                if key == 2 {
                    n2 = dv_hex(bufaddr(dv_expb), s, e, DV_EXP);
                    ok = 1;
                }
                if key == 3 {
                    ok = 0;
                }
                if key == 4 {
                    dv_name = s;
                    dv_nlen = kl;
                }
                key = 0;
            }
        }
    }
    return 0;
}

// ---- RFC 9380 J.10.1 lines.
@range(MAX_SRC) var dv_ts: [u64; 20];
@range(MAX_SRC) var dv_te: [u64; 20];

// One record line src[s..e) with the DST dv_dstb[0..dlen).
fn dv_rfc_line(s: u64, e: u64, dlen: u64) -> u64 {
    if dlen > 255 {
        exit(5);
    }
    let end = e;
    if end > len {
        end = len;
    }
    // split the line into tokens (the first 20 kept; nt stops counting at 21)
    let nt = 0;
    let p = s;
    let st = 0;
    let tok = 0;
    while p <= end && p < MAX_SRC fuel MAX_SRC {
        if p < end && src[p] != ' ' {
            if tok == 0 {
                st = p;
                tok = 1;
            }
        } else if tok == 1 {
            if nt < 20 {
                dv_ts[nt] = st;
                dv_te[nt] = p;
            }
            if nt < 21 {
                nt = nt + 1;
            }
            tok = 0;
        }
        p = p + 1;
    }
    if nt == 0 {
        return 0;
    }
    let t0 = dv_ts[0];
    let t0e = dv_te[0];
    dv_name = t0;
    dv_nlen = 0;
    if t0e >= t0 {
        dv_nlen = t0e - t0;
    }
    if dv_nlen > 16 {
        dv_nlen = 16;
    }
    if nt != 17 {
        dv_result(0, 32);
        return 0;
    }
    let mlen = 0;
    if !(t0e == t0 + 1 && at(t0) == '-') {
        let k = t0;
        while k < t0e && mlen < DV_IN fuel MAX_SRC {
            dv_inb[mlen] = at(k);
            mlen = mlen + 1;
            k = k + 1;
        }
    }
    let exp = bufaddr(dv_expb);
    let inp = bufaddr(dv_inb);
    let out = bufaddr(dv_outb);
    let t = 0;
    while t < 4 fuel 4 {
        dv_fp64(exp + 64 * t, dv_ts[1 + t], dv_te[1 + t]);
        t = t + 1;
    }
    hash_to_g2(E_T + 30, inp, mlen, bufaddr(dv_dstb), dlen);
    dv_g2_out(out, E_T + 30);
    dv_result(dv_same(out, exp, 256), 32);
    let q = 0;
    while q < 2 fuel 2 {
        dv_fp64(inp, dv_ts[5 + 2 * q], dv_te[5 + 2 * q]);
        dv_fp64(inp + 64, dv_ts[6 + 2 * q], dv_te[6 + 2 * q]);
        t = 0;
        while t < 4 fuel 4 {
            dv_fp64(exp + 64 * t, dv_ts[9 + 4 * q + t], dv_te[9 + 4 * q + t]);
            t = t + 1;
        }
        ep_fp_in(E_T + 20, inp);
        ep_fp_in(E_T + 21, inp + 64);
        h2g_map(E_T + 30, E_T + 20);
        dv_g2_out(out, E_T + 30);
        dv_result(dv_same(out, exp, 256), 33);
        q = q + 1;
    }
    return 0;
}

fn dv_rfc(start: u64) -> u64 {
    // "dst DST"
    let i = start;
    let k = 0;
    while k < 64 && i < len && src[i] != ' ' fuel 64 {
        i = i + 1;
        k = k + 1;
    }
    if i < len {
        i = i + 1;
    }
    let dlen = 0;
    while dlen < 255 && i < len && src[i] != 10 fuel 255 {
        dv_dstb[dlen] = src[i];
        dlen = dlen + 1;
        i = i + 1;
    }
    let s = i;
    let p = i;
    while p < len fuel MAX_SRC {
        if src[p] == 10 {
            dv_rfc_line(s, p, dlen);
            s = p + 1;
        }
        p = p + 1;
    }
    if s < len {
        dv_rfc_line(s, len, dlen);
    }
    return 0;
}

fn eip2537_drv_main() -> u64 {
    read_all();
    // an optional first line: the precompile (tests/crypto/eip2537/run.sh)
    let start = 0;
    if len > 0 && src[0] >= '0' && src[0] <= '9' {
        let op = 0;
        let p = 0;
        while p < 8 && p < len && src[p] >= '0' && src[p] <= '9' fuel 8 {
            op = wadd(wmul(op, 10), src[p] & 15);
            p = p + 1;
        }
        if p < len && src[p] == 10 {
            p = p + 1;
        }
        dv_op = op;
        start = p;
    }
    dv_pass = 0;
    dv_fail = 0;
    dv_rec = 0;
    bls2537_init();
    if dv_op == 0 {
        dv_rfc(start);
    } else {
        dv_json(start);
    }
    put('p'); put('a'); put('s'); put('s'); put(' ');
    put_num(dv_pass);
    put(' '); put('f'); put('a'); put('i'); put('l'); put(' ');
    put_num(dv_fail);
    put(10);
    flush();
    if dv_fail != 0 {
        return 1;
    }
    return 0;
}
