var drv_mode: u64;
// ecrecover driver, linked by src-tl/tests/crypto_secp256k1.tl and
// crypto_sign.tl (each sets drv_mode before ecrecover_drv_main): each stdin
// line is "hash r s recid" with hash, r, s in hex (up to 64 digits, optional
// 0x) and recid in decimal (0, 1, 2, 3, or v = 27, 28). Prints X || Y as 128
// hex digits, or "fail". With drv_mode nonzero it appends " low" or " high"
// for s (EIP-2), and with drv_mode 'a' also " " and the recovered address
// (40 hex digits, keccak256(X || Y)[12..32], through ecrecover.tl). With
// drv_mode 'p' it runs the 128-byte precompile input format instead (see
// drv_pre).

@range(MAX_SRC) var drv_pos: u64;

fn drv_skip() -> u64 {
    let p = drv_pos;
    while p < len && (at(p) == ' ' || at(p) == '\t' || at(p) == '\r') fuel MAX_SRC {
        p = p + 1;
    }
    drv_pos = p;
    return 0;
}

// Past the end of the line, at most len.
fn drv_eol() -> u64 {
    let p = drv_pos;
    while p < len && at(p) != '\n' fuel MAX_SRC {
        p = p + 1;
    }
    drv_pos = p;
    if p < len {
        drv_pos = p + 1;
    }
    return 0;
}

fn drv_hexval(c: u64) -> u64 {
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

// Parses a hex token into slot d; returns 0 when malformed.
@pre(d < SK_NSLOT)
fn drv_hex(d: u64) -> u64 {
    drv_skip();
    let p = drv_pos;
    if p + 1 < len && at(p) == '0' && (at(p + 1) == 'x' || at(p + 1) == 'X') {
        p = p + 2;
    }
    let s = p;
    while p < len && drv_hexval(at(p)) < 16 fuel MAX_SRC {
        p = p + 1;
    }
    drv_pos = p;
    if p <= s {
        return 0;
    }
    // q: the digit's nibble index from the least significant end.
    let q = p - s;
    if q > 64 {
        return 0;
    }
    let i = 0;
    while i < 8 fuel 8 {
        skf[d * 8 + i] = 0;
        i = i + 1;
    }
    let k = s;
    while q > 0 fuel 64 {
        q = q - 1;
        let dv = drv_hexval(at(k)) & 15;
        skf[d * 8 + q / 8] = skf[d * 8 + q / 8] | (dv << (4 * (q % 8)));
        k = k + 1;
    }
    return 1;
}

fn drv_dec() -> u64 {
    drv_skip();
    let p = drv_pos;
    let v = 0;
    let n = 0;
    while n < 18 && v < 100000000000000000 && p < len fuel 32 {
        let c = at(p);
        if c < '0' || c > '9' {
            break;
        }
        v = v * 10 + (c - '0');
        p = p + 1;
        n = n + 1;
    }
    drv_pos = p;
    if n == 0 {
        return 1000;
    }
    return v;
}

fn drv_nib(v: u64) -> u64 {
    if v < 10 {
        return '0' + v;
    }
    return 'a' + v - 10;
}

@pre(a < SK_NSLOT)
fn drv_put_hex(a: u64) -> u64 {
    let k = 0;
    while k < 8 fuel 8 {
        let x = skf[a * 8 + 7 - k];
        let j = 0;
        while j < 8 fuel 8 {
            put(drv_nib((x >> (28 - 4 * j)) & 15));
            j = j + 1;
        }
        k = k + 1;
    }
    return 0;
}

// Precompile mode (drv_mode 'p'): each stdin line is the raw precompile
// input in hex (any length; "-" for empty); prints the output in hex (64
// digits) or "-" for empty output.
fn drv_pre() -> u64 {
    drv_pos = 0;
    let it = 0;
    while it < MAX_SRC && drv_pos < len fuel MAX_SRC {
        it = it + 1;
        drv_skip();
        if at(drv_pos) == '\n' {
            drv_eol();
            continue;
        }
        let i = 0;
        while i < 128 fuel 128 {
            ec_pin[i] = 0;
            i = i + 1;
        }
        let n = 0;
        let p = drv_pos;
        let k = 0;
        while k < MAX_SRC && p + 1 < len && drv_hexval(at(p)) < 16 && drv_hexval(at(p + 1)) < 16 fuel MAX_SRC {
            k = k + 1;
            if n < 128 {
                ec_pin[n] = (drv_hexval(at(p)) & 15) * 16 + (drv_hexval(at(p + 1)) & 15);
                n = n + 1;
            }
            p = p + 2;
        }
        drv_pos = p;
        if ecrecover_precompile() == 32 {
            i = 0;
            while i < 32 fuel 32 {
                put(drv_nib(ec_pout[i] >> 4));
                put(drv_nib(ec_pout[i] & 15));
                i = i + 1;
            }
        } else {
            put('-');
        }
        put('\n');
        drv_eol();
    }
    flush();
    return 0;
}

fn ecrecover_drv_main() -> u64 {
    sk_init();
    read_all();
    if drv_mode == 'p' {
        return drv_pre();
    }
    drv_pos = 0;
    let it = 0;
    while it < MAX_SRC && drv_pos < len fuel MAX_SRC {
        it = it + 1;
        drv_skip();
        if at(drv_pos) == '\n' {
            drv_eol();
            continue;
        }
        let ok = drv_hex(EC_Z);
        if ok == 1 {
            ok = drv_hex(EC_R);
        }
        if ok == 1 {
            ok = drv_hex(EC_S);
        }
        let v = drv_dec();
        if v == 27 {
            v = 0;
        } else if v == 28 {
            v = 1;
        }
        if ok == 1 {
            ok = ec_recover(v);
        }
        if ok == 1 {
            drv_put_hex(EC_QX);
            drv_put_hex(EC_QY);
        } else {
            put('f'); put('a'); put('i'); put('l');
        }
        if drv_mode != 0 {
            if ec_low_s == 1 {
                put(' '); put('l'); put('o'); put('w');
            } else {
                put(' '); put('h'); put('i'); put('g'); put('h');
            }
        }
        if drv_mode == 'a' && ok == 1 {
            sk_store_be(EC_QX, 0);
            sk_store_be(EC_QY, 32);
            ec_hash_address();
            put(' ');
            let i = 0;
            while i < 20 fuel 20 {
                put(drv_nib(ec_addr[i] >> 4));
                put(drv_nib(ec_addr[i] & 15));
                i = i + 1;
            }
        }
        put('\n');
        drv_eol();
    }
    flush();
    return 0;
}
