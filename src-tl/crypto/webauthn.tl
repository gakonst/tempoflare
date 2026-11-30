// WebAuthn signature verification for Tempo transactions in tl0: a port of
// verify_webauthn_data_internal (crates/primitives/src/transaction/
// tt_signature.rs) followed by P-256 verification of the digest it returns.
//
// Hook: webauthn_verify(wa, wa_len, hash32, r32, s32, x32, y32), wa the
// webauthn_data bytes (authenticatorData || clientDataJSON, the signature
// bytes before the trailing r || s || x || y), the rest arena addresses of
// big-endian 32-byte values. Returns 0 valid, 2 invalid.
//
// Rules, as Tempo applies them:
//  - wa_len >= 37 + 32;
//  - flags = wa[32]: UP (0x01) or UV (0x04) set, AT (0x40) clear, ED (0x80)
//    clear, so authenticatorData is exactly wa[0..37];
//  - clientDataJSON = wa[37..] must deserialize with serde_json (1.0.151,
//    from_slice) into struct { type: &str, challenge: &str }: a JSON object,
//    or a 2-element array [type, challenge], with surrounding whitespace only;
//    unknown members are skipped but must be valid JSON (serde_json's
//    ignore_value: strings may hold any bytes >= 0x20 and valid escapes, \u
//    surrogates unchecked); member names are fully parsed (escapes decoded,
//    surrogates paired, UTF-8 checked) and matched after decoding; a
//    duplicate type or challenge, a missing one, or either not being a string
//    without escapes (a borrowed &str) is an error;
//  - type == "webauthn.get" and challenge == base64url(hash32) unpadded;
//  - digest = sha256(authenticatorData || sha256(clientDataJSON)), then
//    p256_verify(digest, r, s, x, y) (low-s, public key on the curve).
//
// Checked: clientDataJSON is copied into wa_in (Tempo caps webauthn_data at
// 1,920 bytes; longer than WA_MAX is a JSON error), and the parser's cursor,
// end and recorded strings are offsets into it, each @range(WA_MAX), so every
// read is an index proven inside the array.
//
// Build after sha256.tl and p256.tl. Names are prefixed wa_.

const WA_EOF = 256;
const WA_MAX = 8192;

var wa_get: [u8; 12] = "webauthn.get";
var wa_ktype: [u8; 4] = "type";
var wa_kchal: [u8; 9] = "challenge";
var wa_alpha: [u8; 64] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
var wa_b64: [u8; 44];
var wa_kb: [u8; 16];
var wa_kl: u64;       // decoded key length, saturating at 17
var wa_in: [u8; 8256];  // clientDataJSON (WA_MAX bytes and 64 of slack)
@range(WA_MAX) var wa_p: u64;   // cursor (offset in wa_in)
@range(WA_MAX) var wa_e: u64;   // end
var wa_esc: u64;      // the last validated string held an escape
@range(WA_MAX) var wa_ss: u64;  // its raw content start
@range(WA_MAX) var wa_sl: u64;  // and raw length
@range(WA_MAX) var wa_tp: u64;  // type value start, length, count
@range(WA_MAX) var wa_tl: u64;
var wa_tn: u64;
@range(WA_MAX) var wa_cp: u64;  // challenge value start, length, count
@range(WA_MAX) var wa_cl: u64;
var wa_cn: u64;
var wa_h: [u8; 32];   // sha256(clientDataJSON)
var wa_dg: [u8; 32];  // the digest
var wa_err: u64;      // reason code of the last rejection (tests)

// Moves the cursor k bytes on (callers only pass bytes they have read).
fn wa_adv(k: u64) -> u64 {
    if k > 4 {
        rt_fatal(99);
        return 0;
    }
    let q = wa_p + k;
    if q > WA_MAX {
        rt_fatal(99);
        return 0;
    }
    wa_p = q;
    return 0;
}

fn wa_peek() -> u64 {
    if wa_p < wa_e {
        return wa_in[wa_p];
    }
    return WA_EOF;
}

// Bytes left after the cursor.
fn wa_left() -> u64 {
    if wa_p >= wa_e {
        return 0;
    }
    return wa_e - wa_p;
}

fn wa_ws() -> u64 {
    let fk1 = 0;
    while fk1 < 4096 && (wa_p < wa_e) fuel 4096 {
        fk1 = fk1 + 1;
        let c = wa_in[wa_p];
        if c != ' ' && c != '\n' && c != '\t' && c != '\r' {
            return 0;
        }
        wa_adv(1);
    }
    if fk1 == 4096 && wa_p < wa_e {
        rt_fatal(99);           // the loop's fuel ran out
    }
    return 0;
}

@total fn wa_hexv(c: u64) -> u64 {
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

// Four hex digits at wa_p -> value, or 65536 when malformed or short.
fn wa_hex4() -> u64 {
    if wa_left() < 4 {
        return 65536;
    }
    let h0 = wa_hexv(wa_in[wa_p]);
    let h1 = wa_hexv(wa_in[wa_p + 1]);
    let h2 = wa_hexv(wa_in[wa_p + 2]);
    let h3 = wa_hexv(wa_in[wa_p + 3]);
    if h0 == 16 || h1 == 16 || h2 == 16 || h3 == 16 {
        return 65536;
    }
    wa_adv(4);
    return (((h0 & 15) * 16 + (h1 & 15)) * 16 + (h2 & 15)) * 16 + (h3 & 15);
}

// serde_json ignore_str after the opening quote: 0 ok, 1 error.
fn wa_ignore_str() -> u64 {
    let fk2 = 0;
    while fk2 < 4096 fuel 4096 {
        fk2 = fk2 + 1;
        let c = wa_peek();
        if c == WA_EOF || c < 0x20 {
            return 1;
        }
        wa_adv(1);
        if c == '"' {
            return 0;
        }
        if c == '\\' {
            let x = wa_peek();
            if x == WA_EOF {
                return 1;
            }
            wa_adv(1);
            if x == 'u' {
                if wa_hex4() == 65536 {
                    return 1;
                }
            } else if x != '"' && x != '\\' && x != '/' && x != 'b' && x != 'f' && x != 'n' && x != 'r' && x != 't' {
                return 1;
            }
        }
    }
    if fk2 == 4096 {
        rt_fatal(99);           // the loop's fuel ran out
    }
    return 1;
}

fn wa_kpush(b: u64) -> u64 {
    if wa_kl < 16 {
        wa_kb[wa_kl] = b & 255;
    }
    if wa_kl < 17 {
        wa_kl = wa_kl + 1;
    }
    return 0;
}
// Appends code point u as UTF-8 to the decoded key.
fn wa_kcp(u: u64) -> u64 {
    if u < 0x80 {
        return wa_kpush(u);
    }
    if u < 0x800 {
        wa_kpush(0xc0 | (u >> 6));
        return wa_kpush(0x80 | (u & 63));
    }
    if u < 0x10000 {
        wa_kpush(0xe0 | (u >> 12));
        wa_kpush(0x80 | ((u >> 6) & 63));
        return wa_kpush(0x80 | (u & 63));
    }
    wa_kpush(0xf0 | (u >> 18));
    wa_kpush(0x80 | ((u >> 12) & 63));
    wa_kpush(0x80 | ((u >> 6) & 63));
    return wa_kpush(0x80 | (u & 63));
}

// 1 if c is a UTF-8 continuation byte in [lo, hi].
fn wa_cont(lo: u64, hi: u64) -> u64 {
    let c = wa_peek();
    if c == WA_EOF || c < lo || c > hi {
        return 0;
    }
    wa_kpush(c);
    wa_adv(1);
    return 1;
}

// One raw UTF-8 sequence led by byte c (already consumed): 0 ok, 1 error
// (Rust str::from_utf8: no overlongs, no surrogates, <= U+10FFFF). The
// first continuation byte lies in [lo, hi], the other n - 1 in [0x80, 0xbf].
fn wa_seq(lo: u64, hi: u64, n: u64) -> u64 {
    if wa_cont(lo, hi) == 0 {
        return 1;
    }
    let i = 1;
    while i < n fuel 3 {
        if wa_cont(0x80, 0xbf) == 0 {
            return 1;
        }
        i = i + 1;
    }
    return 0;
}

fn wa_utf8(c: u64) -> u64 {
    if c >= 0xc2 && c <= 0xdf {
        return wa_seq(0x80, 0xbf, 1);
    }
    if c == 0xe0 {
        return wa_seq(0xa0, 0xbf, 2);
    }
    if (c >= 0xe1 && c <= 0xec) || c == 0xee || c == 0xef {
        return wa_seq(0x80, 0xbf, 2);
    }
    if c == 0xed {
        return wa_seq(0x80, 0x9f, 2);
    }
    if c == 0xf0 {
        return wa_seq(0x90, 0xbf, 3);
    }
    if c >= 0xf1 && c <= 0xf3 {
        return wa_seq(0x80, 0xbf, 3);
    }
    if c == 0xf4 {
        return wa_seq(0x80, 0x8f, 3);
    }
    return 1;
}

// serde_json parse_str (validate = true) after the opening quote: decodes
// into wa_kb / wa_kl, records wa_ss, wa_sl (raw content) and wa_esc.
// 0 ok, 1 error.
fn wa_str() -> u64 {
    wa_kl = 0;
    wa_esc = 0;
    wa_ss = wa_p;
    let fk3 = 0;
    while fk3 < 4096 fuel 4096 {
        fk3 = fk3 + 1;
        let c = wa_peek();
        if c == WA_EOF || c < 0x20 {
            return 1;
        }
        let q = wa_p;
        wa_adv(1);
        if c == '"' {
            if q >= wa_ss {
                wa_sl = q - wa_ss;
            }
            return 0;
        }
        if c == '\\' {
            wa_esc = 1;
            let x = wa_peek();
            if x == WA_EOF {
                return 1;
            }
            wa_adv(1);
            if x == 'u' {
                let u = wa_hex4();
                if u == 65536 || (u >= 0xdc00 && u <= 0xdfff) {
                    return 1;
                }
                if u >= 0xd800 && u <= 0xdbff {
                    if wa_peek() != '\\' {
                        return 1;
                    }
                    wa_adv(1);
                    if wa_peek() != 'u' {
                        return 1;
                    }
                    wa_adv(1);
                    let u2 = wa_hex4();
                    if u2 == 65536 || u2 < 0xdc00 || u2 > 0xdfff {
                        return 1;
                    }
                    u = ((u - 0xd800) << 10) + (u2 - 0xdc00) + 0x10000;
                }
                wa_kcp(u);
            } else if x == '"' || x == '\\' || x == '/' {
                wa_kpush(x);
            } else if x == 'b' {
                wa_kpush(8);
            } else if x == 'f' {
                wa_kpush(12);
            } else if x == 'n' {
                wa_kpush(10);
            } else if x == 'r' {
                wa_kpush(13);
            } else if x == 't' {
                wa_kpush(9);
            } else {
                return 1;
            }
        } else if c >= 0x80 {
            wa_kpush(c);
            if wa_utf8(c) != 0 {
                return 1;
            }
        } else {
            wa_kpush(c);
        }
    }
    if fk3 == 4096 {
        rt_fatal(99);           // the loop's fuel ran out
    }
    return 1;
}

// 1 if the decoded key equals the n bytes of which (0 type, 1 challenge).
fn wa_key_is(which: u64) -> u64 {
    let n = 4;
    if which == 1 {
        n = 9;
    }
    if wa_kl != n {
        return 0;
    }
    let i = 0;
    while i < n fuel 9 {
        let k = wa_ktype[i % 4];
        if which == 1 {
            k = wa_kchal[i];
        }
        if wa_kb[i] != k {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

// Digits for ignore_integer and friends: 1 if any [0-9] was consumed.
fn wa_digits() -> u64 {
    let n = 0;
    let fk4 = 0;
    while fk4 < 4096 fuel 4096 {
        fk4 = fk4 + 1;
        let c = wa_peek();
        if c < '0' || c > '9' {
            return n;
        }
        wa_adv(1);
        n = 1;
    }
    if fk4 == 4096 {
        rt_fatal(99);           // the loop's fuel ran out
    }
    return n;
}

fn wa_number() -> u64 {
    if wa_peek() == '-' {
        wa_adv(1);
    }
    let c = wa_peek();
    if c == '0' {
        wa_adv(1);
        let d = wa_peek();
        if d >= '0' && d <= '9' {
            return 1;
        }
    } else if c >= '1' && c <= '9' {
        wa_digits();
    } else {
        return 1;
    }
    if wa_peek() == '.' {
        wa_adv(1);
        if wa_digits() == 0 {
            return 1;
        }
    }
    let e = wa_peek();
    if e == 'e' || e == 'E' {
        wa_adv(1);
        let sg = wa_peek();
        if sg == '+' || sg == '-' {
            wa_adv(1);
        }
        if wa_digits() == 0 {
            return 1;
        }
    }
    return 0;
}

// The literal bytes t[0..n) of wa_get-like arrays are short: compare inline.
fn wa_ident(a: u64, b: u64, c: u64, d: u64, n: u64) -> u64 {
    if wa_left() < n || n > 4 {
        return 1;
    }
    if wa_in[wa_p] != a || wa_in[wa_p + 1] != b || wa_in[wa_p + 2] != c {
        return 1;
    }
    if n == 4 && wa_in[wa_p + 3] != d {
        return 1;
    }
    wa_adv(n);
    return 0;
}

// serde_json ignore_value (after whitespace): 0 ok, 1 error. Each level
// reads a byte before it recurses, so the depth stays below the WA_MAX-byte
// input and dep (WA_MAX at the top) never runs out.
@rec(WA_MAX) fn wa_value(dep: u64) -> u64 {
    if dep == 0 {
        return 1;
    }
    wa_ws();
    let c = wa_peek();
    if c == 'n' {
        wa_adv(1);
        return wa_ident('u', 'l', 'l', 0, 3);
    }
    if c == 't' {
        wa_adv(1);
        return wa_ident('r', 'u', 'e', 0, 3);
    }
    if c == 'f' {
        wa_adv(1);
        return wa_ident('a', 'l', 's', 'e', 4);
    }
    if c == '-' || (c >= '0' && c <= '9') {
        return wa_number();
    }
    if c == '"' {
        wa_adv(1);
        return wa_ignore_str();
    }
    if c == '[' {
        wa_adv(1);
        wa_ws();
        if wa_peek() == ']' {
            wa_adv(1);
            return 0;
        }
        let fk5 = 0;
        while fk5 < 4096 fuel 4096 {
            fk5 = fk5 + 1;
            if wa_value(dep - 1) != 0 {
                return 1;
            }
            wa_ws();
            let x = wa_peek();
            if x == ']' {
                wa_adv(1);
                return 0;
            }
            if x != ',' {
                return 1;
            }
            wa_adv(1);
        }
        if fk5 == 4096 {
            rt_fatal(99);           // the loop's fuel ran out
        }
        return 1;
    }
    if c == '{' {
        wa_adv(1);
        wa_ws();
        if wa_peek() == '}' {
            wa_adv(1);
            return 0;
        }
        let fk6 = 0;
        while fk6 < 4096 fuel 4096 {
            fk6 = fk6 + 1;
            wa_ws();
            if wa_peek() != '"' {
                return 1;
            }
            wa_adv(1);
            if wa_ignore_str() != 0 {
                return 1;
            }
            wa_ws();
            if wa_peek() != ':' {
                return 1;
            }
            wa_adv(1);
            if wa_value(dep - 1) != 0 {
                return 1;
            }
            wa_ws();
            let y = wa_peek();
            if y == '}' {
                wa_adv(1);
                return 0;
            }
            if y != ',' {
                return 1;
            }
            wa_adv(1);
        }
        if fk6 == 4096 {
            rt_fatal(99);           // the loop's fuel ran out
        }
        return 1;
    }
    return 1;
}

// A borrowed &str value (whitespace skipped before): a string without
// escapes. Records its raw bytes in wa_ss / wa_sl. 0 ok, 1 error.
fn wa_borrowed() -> u64 {
    wa_ws();
    if wa_peek() != '"' {
        return 1;
    }
    wa_adv(1);
    if wa_str() != 0 {
        return 1;
    }
    return wa_esc;
}


// clientDataJSON, wa[37..wa_len) -> wa_tp/wa_tl, wa_cp/wa_cl. 0 ok, 1 error.
@span(wa, wa_len) fn wa_client_data(wa: u64, wa_len: u64) -> u64 {
    if wa_len < 37 {
        return 1;
    }
    let n = wa_len - 37;
    if n > WA_MAX {
        return 1;
    }
    let j = 0;
    while j < n fuel 8192 {
        let k = j + 37;
        if k < wa_len {
            wa_in[j] = load8(wa + k);
        }
        j = j + 1;
    }
    wa_p = 0;
    wa_e = n;
    wa_tn = 0;
    wa_cn = 0;
    wa_ws();
    let c = wa_peek();
    if c == '[' {
        wa_adv(1);
        if wa_borrowed() != 0 {
            return 1;
        }
        wa_tp = wa_ss;
        wa_tl = wa_sl;
        wa_ws();
        if wa_peek() != ',' {
            return 1;
        }
        wa_adv(1);
        if wa_borrowed() != 0 {
            return 1;
        }
        wa_cp = wa_ss;
        wa_cl = wa_sl;
        wa_ws();
        if wa_peek() != ']' {
            return 1;
        }
        wa_adv(1);
        wa_tn = 1;
        wa_cn = 1;
    } else if c == '{' {
        wa_adv(1);
        wa_ws();
        if wa_peek() == '}' {
            wa_adv(1);
        } else {
            let more = 1;
            let fk7 = 0;
            while fk7 < 4096 && (more == 1) fuel 4096 {
                fk7 = fk7 + 1;
                wa_ws();
                if wa_peek() != '"' {
                    return 1;
                }
                wa_adv(1);
                if wa_str() != 0 {
                    return 1;
                }
                let which = 2;
                if wa_key_is(0) == 1 {
                    which = 0;
                }
                if wa_key_is(1) == 1 {
                    which = 1;
                }
                wa_ws();
                if wa_peek() != ':' {
                    return 1;
                }
                wa_adv(1);
                if which == 2 {
                    if wa_value(WA_MAX) != 0 {
                        return 1;
                    }
                } else {
                    if wa_borrowed() != 0 {
                        return 1;
                    }
                    if which == 0 {
                        if wa_tn != 0 {
                            return 1;
                        }
                        wa_tn = 1;
                        wa_tp = wa_ss;
                        wa_tl = wa_sl;
                    } else {
                        if wa_cn != 0 {
                            return 1;
                        }
                        wa_cn = 1;
                        wa_cp = wa_ss;
                        wa_cl = wa_sl;
                    }
                }
                wa_ws();
                let y = wa_peek();
                if y == '}' {
                    wa_adv(1);
                    more = 0;
                } else if y == ',' {
                    wa_adv(1);
                } else {
                    return 1;
                }
            }
            if fk7 == 4096 && more == 1 {
                rt_fatal(99);           // the loop's fuel ran out
            }
        }
    } else {
        return 1;
    }
    wa_ws();
    if wa_p != wa_e {
        return 1;
    }
    if wa_tn == 0 || wa_cn == 0 {
        return 1;
    }
    return 0;
}

// wa_b64[0..43] = base64url(32 bytes at h), no padding.
@span(h, 32) fn wa_b64url(h: u64) -> u64 {
    let j = 0;
    while j < 10 fuel 10 {
        let i = 3 * j;
        let o = 4 * j;
        let v = (load8(h + i) << 16) | (load8(h + i + 1) << 8) | load8(h + i + 2);
        wa_b64[o] = wa_alpha[(v >> 18) & 63];
        wa_b64[o + 1] = wa_alpha[(v >> 12) & 63];
        wa_b64[o + 2] = wa_alpha[(v >> 6) & 63];
        wa_b64[o + 3] = wa_alpha[v & 63];
        j = j + 1;
    }
    let w = (load8(h + 30) << 8) | load8(h + 31);
    wa_b64[40] = wa_alpha[(w >> 10) & 63];
    wa_b64[41] = wa_alpha[(w >> 4) & 63];
    wa_b64[42] = wa_alpha[(w << 2) & 63];
    return 0;
}

// verify_webauthn_data_internal: 0 with the digest in wa_dg, else a
// nonzero reason (1 short, 2 flags UP/UV, 3 AT, 4 ED, 5 JSON, 6 type,
// 7 challenge).
@span(wa, wa_len, hash32, 32) fn wa_digest(wa: u64, wa_len: u64, hash32: u64) -> u64 {
    if wa_len < 69 {
        return 1;
    }
    let flags = load8(wa + 32);
    if (flags & 5) == 0 {
        return 2;
    }
    if (flags & 0x40) != 0 {
        return 3;
    }
    if (flags & 0x80) != 0 {
        return 4;
    }
    if wa_client_data(wa, wa_len) != 0 {
        return 5;
    }
    if wa_tl != 12 {
        return 6;
    }
    let i = 0;
    while i < 12 fuel 12 {
        if wa_in[wa_tp + i] != wa_get[i] {
            return 6;
        }
        i = i + 1;
    }
    wa_b64url(hash32);
    if wa_cl != 43 {
        return 7;
    }
    i = 0;
    while i < 43 fuel 43 {
        if wa_in[wa_cp + i] != wa_b64[i] {
            return 7;
        }
        i = i + 1;
    }
    sha256_init();
    sha256_update(bufaddr(wa_in), wa_e);
    sha256_final();
    i = 0;
    while i < 32 fuel 32 {
        wa_h[i] = s2out[i];
        i = i + 1;
    }
    sha256_init();
    sha256_update(wa, 37);
    sha256_update(bufaddr(wa_h), 32);
    sha256_final();
    i = 0;
    while i < 32 fuel 32 {
        wa_dg[i] = s2out[i];
        i = i + 1;
    }
    return 0;
}

// Node hook: 0 valid, 2 invalid.
@span(wa, wa_len, hash32, 32, r32, 32, s32, 32, x32, 32, y32, 32) fn webauthn_verify(wa: u64, wa_len: u64, hash32: u64, r32: u64, s32: u64, x32: u64, y32: u64) -> u64 {
    wa_err = wa_digest(wa, wa_len, hash32);
    if wa_err != 0 {
        return 2;
    }
    let e = p256_verify(wa_dg, r32, s32, x32, y32);
    if e != 0 {
        wa_err = 8;
    }
    return e;
}
