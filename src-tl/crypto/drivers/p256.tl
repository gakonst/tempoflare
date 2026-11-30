// P-256 / WebAuthn test driver (build: rt.tl crypto/sha256.tl crypto/p256.tl
// crypto/webauthn.tl crypto/drivers/p256.tl). Each stdin line is one of
//
//   P <hash> <r> <s> <x> <y> <expected>        p256_verify
//   W <webauthn_data> <hash> <r> <s> <x> <y> <expected>   webauthn_verify
//   D <webauthn_data> <hash> <reason> <digest or ->       webauthn digest only
//   V <input> <output or ->     p256_verify_precompile (EIP-7951 P256VERIFY)
//
// with hex fields (32-byte ones exactly 64 digits, webauthn_data any even
// length, "-" for empty) and decimal expectations (0 valid, 2 invalid; reason
// as wa_digest returns it; for V the expected precompile output bytes, "-"
// for empty). Lines starting with '#' and blank lines are
// skipped. Prints one "bad <line> ..." per mismatch and a summary
// "p256: <pass> / <total> passed"; exits 1 on any mismatch.

@range(MAX_SRC) var dv_pos: u64;
var dv_line: u64;
var dv_lbl: [u8; 32] = "bad p256: / passed got";

fn dv_hexv(c: u64) -> u64 {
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

fn dv_skip() -> u64 {
    let p = dv_pos;
    while p < len && (src[p] == ' ' || src[p] == '	' || src[p] == '
') fuel MAX_SRC {
        p = p + 1;
    }
    dv_pos = p;
    return 0;
}

// Hex token -> bytes at dst (room for cap); returns the byte count, or
// 1000000 if malformed or longer than cap.
@span(dst, cap)
fn dv_hex(dst: u64, cap: u64) -> u64 {
    dv_skip();
    let p = dv_pos;
    if p < len && src[p] == '-' {
        dv_pos = p + 1;
        return 0;
    }
    let s = p;
    while p < len && dv_hexv(src[p]) < 16 fuel MAX_SRC {
        p = p + 1;
    }
    dv_pos = p;
    let n = 0;
    if p > s {
        n = p - s;
    }
    if n % 2 == 1 || n / 2 > cap {
        return 1000000;
    }
    let i = 0;
    let q = s;
    while i < n / 2 && i < cap && q < MAX_SRC - 1 fuel MAX_SRC {
        store8(dst + i, (dv_hexv(src[q]) & 15) * 16 + (dv_hexv(src[q + 1]) & 15));
        q = q + 2;
        i = i + 1;
    }
    return n / 2;
}

fn dv_num() -> u64 {
    dv_skip();
    let p = dv_pos;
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
    dv_pos = p;
    return v;
}

fn dv_eol() -> u64 {
    let p = dv_pos;
    while p < len && src[p] != '
' fuel MAX_SRC {
        p = p + 1;
    }
    if p < len {
        p = p + 1;
    }
    dv_pos = p;
    return 0;
}

fn dv_word(s: u64, e: u64) -> u64 {
    let i = s;
    while i < e fuel 32 {
        put(dv_lbl[i]);
        i = i + 1;
    }
    return 0;
}

fn dv_bad(got: u64, exp: u64) -> u64 {
    dv_word(0, 3);
    put(' ');
    put_num(dv_line);
    put(' ');
    dv_word(19, 22);
    put(' ');
    put_num(got);
    put(' ');
    put_num(exp);
    put('\n');
    return 0;
}

fn p256_drv_main() -> u64 {
    read_all();
    let m = rt_alloc(16384);
    let h = m;
    let r = m + 32;
    let s = m + 64;
    let x = m + 96;
    let y = m + 128;
    let dg = m + 160;
    let wa = m + 256;
    let total = 0;
    let pass = 0;
    let it = 0;
    while it < MAX_SRC && dv_pos < len fuel MAX_SRC {
        it = it + 1;
        dv_line = it;
        dv_skip();
        let c = 0;
        if dv_pos < len {
            c = src[dv_pos];
            dv_pos = dv_pos + 1;
        }
        let got = 0;
        let exp = 0;
        let ok = 0;
        if c == 'P' {
            let k = dv_hex(h, 32) + dv_hex(r, 32) + dv_hex(s, 32) + dv_hex(x, 32) + dv_hex(y, 32);
            exp = dv_num();
            if k != 160 {
                exit(5);
            }
            got = p256_verify(h, r, s, x, y);
            ok = 1;
        } else if c == 'W' {
            let wl = dv_hex(wa, 8192);
            let k2 = dv_hex(h, 32) + dv_hex(r, 32) + dv_hex(s, 32) + dv_hex(x, 32) + dv_hex(y, 32);
            exp = dv_num();
            if k2 != 160 || wl > 8192 {
                exit(5);
            }
            got = webauthn_verify(wa, wl, h, r, s, x, y);
            ok = 1;
        } else if c == 'V' {
            let vin = m + 256;
            let vexp = m + 9000;
            let vout = m + 10000;
            let vn = dv_hex(vin, 4096);
            let ven = dv_hex(vexp, 64);
            if vn > 4096 || ven > 64 {
                exit(5);
            }
            let vi = 0;
            while vi < 64 fuel 64 {
                store8(vout + vi, 170);
                vi = vi + 1;
            }
            let vl = p256_verify_precompile(vin, vn, vout);
            got = 0;
            if vl != ven {
                got = 1;
            }
            vi = 0;
            while vi < 64 fuel 64 {
                let want = 170;
                if vi < ven {
                    want = load8(vexp + vi);
                }
                if load8(vout + vi) != want {
                    got = 1;
                }
                vi = vi + 1;
            }
            ok = 1;
        } else if c == 'D' {
            let wl2 = dv_hex(wa, 8192);
            let k3 = dv_hex(h, 32);
            exp = dv_num();
            let dn = dv_hex(dg, 32);
            if k3 != 32 || wl2 > 8192 {
                exit(5);
            }
            got = wa_digest(wa, wl2, h);
            if got == 0 && dn == 32 {
                let i = 0;
                while i < 32 fuel 32 {
                    if wa_dg[i] != load8(dg + i) {
                        got = 99;
                    }
                    i = i + 1;
                }
            }
            ok = 1;
        }
        if ok == 1 {
            total = wadd(total, 1);
            if got == exp {
                pass = wadd(pass, 1);
            } else {
                dv_bad(got, exp);
            }
        }
        if dv_pos > 0 {
            dv_pos = dv_pos - 1;
        }
        dv_eol();
    }
    dv_word(4, 9);
    put(' ');
    put_num(pass);
    put(' ');
    put('/');
    put(' ');
    put_num(total);
    put(' ');
    dv_word(12, 18);
    put('\n');
    flush();
    if pass != total {
        return 1;
    }
    return 0;
}
