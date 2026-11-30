// WebAuthn clientDataJSON corpus generator (differential tests against
// Tempo's verify_webauthn_data_internal, through tests/crypto/shim).
// Build: rt.tl crypto/sha256.tl crypto/p256.tl crypto/webauthn.tl
// crypto/drivers/webauthn_fuzz.tl. Usage: echo N SEED | webauthn_fuzz
// (decimal, from stdin; 1000 and 1 when absent).
//
// Prints N lines "D <webauthn_data> <hash> <reason> <digest|->" (the p256
// driver's digest-only format) with this tree's wa_digest verdicts. Each
// clientDataJSON is assembled from a snippet table: the object form with
// type / challenge / unknown members in random order and multiplicity
// (duplicates), escaped and look-alike keys and values, unknown values of
// every JSON kind (nesting up to depth 300, bad numbers, bad escapes, lone
// surrogates, invalid UTF-8, control bytes), JSON and non-JSON whitespace,
// the 2-element array form, top-level garbage, then 0-3 byte mutations
// (insert, delete, replace, truncate). authenticatorData flags are mostly
// UP|UV, sometimes one of the rejected combinations.
//
// Table escapes: backquote '"', tilde '\', '@' the challenge (base64url of
// the hash), '%' the challenge with its first char made '+', '^' 0xff,
// '$' U+00E9, '#' an encoded surrogate, '*' 0x01, '!' an overlong NUL,
// '<' LF, '>' TAB, '?' CR, ';' VT, '&' FF, '(' U+00A0, ')' NUL.
// Names are prefixed wf_.

const WF_TK = 0;
const WF_NTK = 9;
const WF_TV = 9;
const WF_NTV = 11;
const WF_CK = 20;
const WF_NCK = 5;
const WF_CV = 25;
const WF_NCV = 9;
const WF_XK = 34;
const WF_NXK = 19;
const WF_XV = 53;
const WF_NXV = 44;
const WF_WS = 97;
const WF_NWS = 11;
const WF_TOP = 108;
const WF_NTOP = 8;
const WF_NSNIP = 116;
const WF_CAP = 2400;

var wf_tab: [u8; 976] = "`type`|`~u0074ype`|`typ~u0065`|`Type`|`type `|`~u0074~u0079~u0070~u0065`|`ty~/pe`|`type~u0000`|`typ`|`webauthn.get`|`webauthn.create`|`webauthn~u002eget`|`webauthn.get `|`WEBAUTHN.GET`|null|1|[`webauthn.get`]|`webauthn~/get`|`webauthn.ge`|`$webauthn.get`|`challenge`|`~u0063hallenge`|`challeng~u0065`|`Challenge`|`challenge~u0000`|`@`|`@=`|`x@`|`@~u0041`|null|``|`%`|`@ `|{`@`:1}|`origin`|`crossOrigin`|`tokenBinding`|`other_keys_can_be_added_here`|`$`|`~ud83d~ude00`|`~ud800`|`~udc00`|`^`|`#`|`a~u0000b`|``|`~ud83dx`|`~ud83d~u0041`|`!`|`*`|`~x`|`~uD83D~uDE00`|`typ~u0065x`|`https://example.com`|false|true|null|0|-0|1.5e10|01|1.|-|1e|1E+2|-12.5E-3|tru|nul|[]|{}|[1,[2,[3,{`a`:[]}]]]|{`a`:{`b`:{`c`:null}}}|[1,]|{`a`:1,}|`~ud800`|`^`|`*`|`~x`|`~u12`|`$`|`!`|[  ]|{`a` 1}|[1 2]|`~ud83d~ude00`|`~/~b~f~n~r~t~~~``|{`type`:`x`,`challenge`:1}|[`webauthn.get`,`@`]|`#`|{`a`:[{},[],``]}|00|0.0e0|-01|1e+|9999999999999999999999999999|`(`|`<`|| |<|>|?<  |   || |;|&|(||x|}|,|{}|)| <|]|";
var wf_off: [u64; 117];
var wf_mut: [u8; 17] = "AB{}[],: u0CDEFG";
var wf_flg: [u8; 8];
var wf_s: u64;
var wf_b: [u8; 2464];   // WF_CAP + 64: authenticatorData then clientDataJSON
var wf_h: [u8; 32];
@capacity(WF_CAP, drop) var wf_n: u64;
@range(MAX_SRC) var wf_pos: u64;

fn wf_rnd() -> u64 {
    let x = wf_s;
    x = x ^ (x << 13);
    x = x ^ (x >> 7);
    x = x ^ (x << 17);
    wf_s = x;
    return x >> 11;
}

fn wf_below(n: u64) -> u64 {
    if n == 0 {
        return 0;
    }
    return wf_rnd() % n;
}

fn wf_put(c: u64) -> u64 {
    if wf_n < WF_CAP {
        wf_b[wf_n] = c & 255;
        wf_n = wf_n + 1;
    }
    return 0;
}

fn wf_chal(from: u64) -> u64 {
    let i = from;
    while i < 43 fuel 43 {
        wf_put(wa_b64[i]);
        i = i + 1;
    }
    return 0;
}

fn wf_emit(c: u64) -> u64 {
    if c == '`' { return wf_put(34); }
    if c == '~' { return wf_put(92); }
    if c == '@' { return wf_chal(0); }
    if c == '%' { wf_put('+'); return wf_chal(1); }
    if c == '^' { return wf_put(0xff); }
    if c == '$' { wf_put(0xc3); return wf_put(0xa9); }
    if c == '#' { wf_put(0xed); wf_put(0xa0); return wf_put(0x80); }
    if c == '*' { return wf_put(1); }
    if c == '!' { wf_put(0xc0); return wf_put(0x80); }
    if c == '<' { return wf_put(10); }
    if c == '>' { return wf_put(9); }
    if c == '?' { return wf_put(13); }
    if c == ';' { return wf_put(11); }
    if c == '&' { return wf_put(12); }
    if c == '(' { wf_put(0xc2); return wf_put(0xa0); }
    if c == ')' { return wf_put(0); }
    return wf_put(c);
}

fn wf_snip(k: u64) -> u64 {
    if k >= WF_NSNIP {
        return 0;
    }
    let e = wf_off[k + 1];
    let i = wf_off[k];
    while i + 1 < e && i < 976 fuel 976 {
        wf_emit(wf_tab[i]);
        i = i + 1;
    }
    return 0;
}

// One snippet of group base/count, biased to its first (valid) entry.
fn wf_pick(base: u64, count: u64) -> u64 {
    if wf_below(4) == 0 {
        return wf_snip(base + wf_below(count));
    }
    return wf_snip(base);
}

fn wf_ws() -> u64 {
    if wf_below(4) != 0 {
        return 0;
    }
    if wf_below(10) == 0 {
        return wf_snip(WF_WS + wf_below(WF_NWS));
    }
    return wf_snip(WF_WS + wf_below(8));
}

fn wf_nest() -> u64 {
    let d = 1 + wf_below(300);
    let o = '[';
    if wf_below(2) == 0 {
        o = '{';
    }
    let i = 0;
    while i < d && i < 300 fuel 300 {
        if o == '[' {
            wf_put('[');
        } else {
            wf_snip(WF_XK);
            wf_put(':');
        }
        i = i + 1;
    }
    wf_put('1');
    i = 0;
    while i < d && i < 300 fuel 300 {
        if o == '[' {
            wf_put(']');
        }
        i = i + 1;
    }
    return 0;
}

fn wf_value() -> u64 {
    if wf_below(12) == 0 {
        return wf_nest();
    }
    if wf_below(2) == 0 {
        return wf_snip(WF_XV + wf_below(7));
    }
    return wf_snip(WF_XV + wf_below(WF_NXV));
}

fn wf_object() -> u64 {
    let nt = 1;
    let nc = 1;
    if wf_below(6) == 0 { nt = wf_below(3); }
    if wf_below(6) == 0 { nc = wf_below(3); }
    let nx = wf_below(4);
    if wf_below(2) == 0 {
        nx = nx / 2;
    }
    let total = nt + nc + nx;
    wf_put('{');
    let k = 0;
    while k < total && k < 16 fuel 16 {
        if k > 0 {
            wf_ws();
            wf_put(',');
        }
        wf_ws();
        let r = wf_below(total - k);
        if r < nt {
            nt = nt - 1;
            wf_pick(WF_TK, WF_NTK);
            wf_ws();
            wf_put(':');
            wf_ws();
            wf_pick(WF_TV, WF_NTV);
        } else if r < nt + nc && nc > 0 {
            nc = nc - 1;
            wf_pick(WF_CK, WF_NCK);
            wf_ws();
            wf_put(':');
            wf_ws();
            wf_pick(WF_CV, WF_NCV);
        } else {
            wf_snip(WF_XK + wf_below(WF_NXK));
            wf_ws();
            wf_put(':');
            wf_ws();
            wf_value();
        }
        wf_ws();
        k = k + 1;
    }
    if wf_below(20) == 0 {
        wf_put(',');
    }
    wf_put('}');
    return 0;
}

fn wf_array() -> u64 {
    wf_put('[');
    wf_ws();
    wf_pick(WF_TV, WF_NTV);
    wf_ws();
    if wf_below(10) != 0 {
        wf_put(',');
        wf_ws();
        wf_pick(WF_CV, WF_NCV);
    }
    if wf_below(8) == 0 {
        wf_put(',');
        wf_value();
    }
    wf_ws();
    wf_put(']');
    return 0;
}

fn wf_mutate() -> u64 {
    if wf_n <= 37 {
        return 0;
    }
    let p = 37 + wf_below(wf_n - 37);
    let op = wf_below(4);
    let c = wf_mut[wf_rnd() % 17];
    if c == 'A' { c = 34; }
    if c == 'B' { c = 92; }
    if c == 'C' { c = 0; }
    if c == 'D' { c = 0x7f; }
    if c == 'E' { c = 0x80; }
    if c == 'F' { c = 0xff; }
    if c == 'G' { c = 9; }
    let n = wf_n;
    if p >= n || n > WF_CAP {
        // never: p < wf_n <= WF_CAP
        return 0;
    }
    if op == 0 && n < WF_CAP {
        let t = 0;
        while t < n - p && t < WF_CAP fuel WF_CAP {
            if t < n {
                let i = n - t;
                if i > 0 {
                    wf_b[i] = wf_b[i - 1];
                }
            }
            t = t + 1;
        }
        wf_b[p] = c & 255;
        wf_n = n + 1;
    } else if op == 1 {
        let j = p;
        while j + 1 < n && j < WF_CAP fuel WF_CAP {
            wf_b[j] = wf_b[j + 1];
            j = j + 1;
        }
        wf_n = n - 1;
    } else if op == 2 {
        wf_b[p] = c & 255;
    } else {
        if p < wf_n { wf_n = p; }
    }
    return 0;
}

fn wf_hexb(b: u64) -> u64 {
    let d = b >> 4;
    if d < 10 { put('0' + d); } else { put('a' + d - 10); }
    d = b & 15;
    if d < 10 { put('0' + d); } else { put('a' + d - 10); }
    return 0;
}

// The next decimal number on stdin, or dflt when there is none.
fn wf_num(dflt: u64) -> u64 {
    let p = wf_pos;
    while p < len && (src[p] == ' ' || src[p] == '
') fuel MAX_SRC {
        p = p + 1;
    }
    let v = 0;
    let n = 0;
    let go = 1;
    while n < 20 fuel 20 {
        n = n + 1;
        if go == 1 && p < len && src[p] >= '0' && src[p] <= '9' {
            v = wadd(wmul(v, 10), src[p] & 15);
            p = p + 1;
        } else {
            if n == 1 {
                v = dflt;
            }
            go = 0;
        }
    }
    wf_pos = p;
    return v;
}

fn main() -> u64 {
    read_all();
    let nvec = wf_num(1000);
    wf_s = 0x9e3779b97f4a7c15 ^ wf_num(1);
    let h = bufaddr(wf_h);
    let k = 0;
    let i = 0;
    while i < 976 fuel 976 {
        if wf_tab[i] == '|' && k < WF_NSNIP {
            k = k + 1;
            wf_off[k] = i + 1;
        }
        i = i + 1;
    }
    wf_flg[0] = 0x00; wf_flg[1] = 0x01; wf_flg[2] = 0x04; wf_flg[3] = 0x41;
    wf_flg[4] = 0x81; wf_flg[5] = 0x45; wf_flg[6] = 0xff; wf_flg[7] = 0x1d;
    let v = 0;
    while v < nvec && v < 1000000 fuel 1000000 {
        i = 0;
        while i < 32 fuel 32 {
            wf_h[i] = wf_rnd() & 255;
            wf_b[i] = wf_rnd() & 255;
            i = i + 1;
        }
        wa_b64url(h);
        let f = 5;
        if wf_below(10) == 0 {
            f = wf_flg[wf_rnd() % 8];
        } else if wf_below(3) == 0 {
            f = 1 + 4 * (wf_rnd() % 2) + 0x18 * (wf_rnd() % 2);
        }
        wf_b[32] = f;
        i = 33;
        while i < 37 fuel 4 {
            wf_b[i] = wf_rnd() & 255;
            i = i + 1;
        }
        wf_n = 37;
        if wf_below(30) == 0 {
            wf_put(0xef); wf_put(0xbb); wf_put(0xbf);
        }
        wf_ws();
        if wf_below(8) == 0 {
            wf_array();
        } else {
            wf_object();
        }
        wf_ws();
        if wf_below(15) == 0 {
            wf_snip(WF_TOP + wf_below(WF_NTOP));
        }
        let m = 0;
        if wf_below(4) == 0 {
            m = 1 + wf_rnd() % 3;
        }
        let t = 0;
        while t < m && t < 3 fuel 3 {
            wf_mutate();
            t = t + 1;
        }
        let wn = wf_n;
        if wn > WF_CAP {
            wn = WF_CAP;
        }
        let r = wa_digest(bufaddr(wf_b), wn, h);
        put('D');
        put(' ');
        i = 0;
        while i < wn && i < WF_CAP fuel WF_CAP {
            wf_hexb(wf_b[i]);
            i = i + 1;
        }
        put(' ');
        i = 0;
        while i < 32 fuel 32 {
            wf_hexb(wf_h[i]);
            i = i + 1;
        }
        put(' ');
        put_num(r);
        put(' ');
        if r == 0 {
            i = 0;
            while i < 32 fuel 32 {
                wf_hexb(wa_dg[i]);
                i = i + 1;
            }
        } else {
            put('-');
        }
        put('\n');
        v = v + 1;
    }
    flush();
    return 0;
}
