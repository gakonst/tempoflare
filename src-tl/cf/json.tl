// A JSON scanner over the input buffer (src-tl/cf/abi.tl tf_inb), for the
// Chain DO core's JSON-RPC answers: values are offsets into tf_inb below
// cj_end, nothing is copied or allocated. tempolang's lib/json.tl builds a
// node tree in mappings of 64 MiB and more (JS_CAP, J_NODE_CAP), which a
// Durable Object's 128 MB cannot hold; the core only needs to find keys in
// objects, walk arrays and read strings, numbers and hex. Every offset is
// checked against cj_end; a malformed text reads as absent (TF_NONE).

@kinds("JSON bytes compared as the characters they are");

@range(TF_IN_CAP) var cj_end: u64;      // the text is tf_inb[0..cj_end)

@total fn cj_set(end: u64) -> u64 {
    if end > TF_IN_CAP {
        cj_end = TF_IN_CAP;
        return 0;
    }
    cj_end = end;
    return 0;
}

@total fn cj_c(o: u64) -> u64 {
    if o >= cj_end {
        return 0;
    }
    return tf_in8(o);
}

// The first non-blank offset at or after o.
@total fn cj_ws(o: u64) -> u64 {
    let i = o;
    while i < cj_end && i < TF_IN_CAP fuel TF_IN_CAP {
        let c = tf_in8(i);
        if c != 32 && c != 9 && c != 10 && c != 13 {
            return i;
        }
        i = i + 1;
    }
    return i;
}

// The offset after the string whose quote is at o (escapes skipped).
@total fn cj_str_end(o: u64) -> u64 {
    let i = wadd(o, 1);
    let esc = 0;
    while i < cj_end && i < TF_IN_CAP fuel TF_IN_CAP {
        let c = tf_in8(i);
        if esc == 1 {
            esc = 0;
        } else if c == 92 {
            esc = 1;
        } else if c == 34 {
            return i + 1;
        }
        i = i + 1;
    }
    return cj_end;
}

// The offset after the value at o.
@total fn cj_skip(o: u64) -> u64 {
    let c = cj_c(o);
    if c == 34 {
        return cj_str_end(o);
    }
    if c == '{' || c == '[' {
        let d = 0;
        let s = 0;                      // 1 in a string, 2 after its backslash
        let i = o;
        while i < cj_end && i < TF_IN_CAP fuel TF_IN_CAP {
            let b = tf_in8(i);
            if s == 2 {
                s = 1;
            } else if s == 1 {
                if b == 92 {
                    s = 2;
                } else if b == 34 {
                    s = 0;
                }
            } else if b == 34 {
                s = 1;
            } else if b == '{' || b == '[' {
                d = wadd(d, 1);
            } else if b == '}' || b == ']' {
                if d <= 1 {
                    return i + 1;
                }
                d = d - 1;
            }
            i = i + 1;
        }
        return cj_end;
    }
    let i = o;
    while i < cj_end && i < TF_IN_CAP fuel TF_IN_CAP {
        let b = tf_in8(i);
        if b == ',' || b == '}' || b == ']' || b == 32 || b == 10 || b == 13 || b == 9 {
            return i;
        }
        i = i + 1;
    }
    return i;
}

// Whether the string at o is exactly the n bytes at k (no escapes).
@total @span(k, n) fn cj_is(o: u64, k: u64, n: u64) -> u64 {
    if cj_c(o) != 34 {
        return 0;
    }
    let i = 0;
    while i < n && i < TF_IN_CAP fuel TF_IN_CAP {
        if cj_c(wadd(wadd(o, 1), i)) != load8(k + i) {
            return 0;
        }
        i = i + 1;
    }
    return cj_c(wadd(wadd(o, 1), n)) == 34;
}

// Object iteration: the first key's offset (its quote), TF_NONE when the
// value at o is not an object or is empty.
@total fn cj_okey(o: u64) -> u64 {
    if cj_c(o) != '{' {
        return TF_NONE;
    }
    let k = cj_ws(wadd(o, 1));
    if cj_c(k) != 34 {
        return TF_NONE;
    }
    return k;
}

// The value of the member whose key is at k.
@total fn cj_oval(k: u64) -> u64 {
    let c = cj_ws(cj_str_end(k));
    if cj_c(c) != ':' {
        return TF_NONE;
    }
    return cj_ws(wadd(c, 1));
}

// The next member's key after the member whose key is at k, TF_NONE at the end.
@total fn cj_onext(k: u64) -> u64 {
    let v = cj_oval(k);
    if v == TF_NONE {
        return TF_NONE;
    }
    let e = cj_ws(cj_skip(v));
    if cj_c(e) != ',' {
        return TF_NONE;
    }
    let n = cj_ws(wadd(e, 1));
    if cj_c(n) != 34 {
        return TF_NONE;
    }
    return n;
}

// The value of the key that is the n bytes at name in the object at o, TF_NONE when absent.
@total @span(name, n) fn cj_get(o: u64, name: u64, n: u64) -> u64 {
    let k = cj_okey(o);
    let it = 0;
    while k != TF_NONE && it < TF_IN_CAP fuel TF_IN_CAP {
        it = it + 1;
        if cj_is(k, name, n) == 1 {
            return cj_oval(k);
        }
        k = cj_onext(k);
    }
    return TF_NONE;
}

// Array iteration: the first element, TF_NONE when not an array or empty.
@total fn cj_first(o: u64) -> u64 {
    if cj_c(o) != '[' {
        return TF_NONE;
    }
    let e = cj_ws(wadd(o, 1));
    if e >= cj_end || cj_c(e) == ']' {
        return TF_NONE;
    }
    return e;
}

@total fn cj_next(e: u64) -> u64 {
    let a = cj_ws(cj_skip(e));
    if cj_c(a) != ',' {
        return TF_NONE;
    }
    let n = cj_ws(wadd(a, 1));
    if n >= cj_end {
        return TF_NONE;
    }
    return n;
}

// The number of elements of the array at o.
@total fn cj_len(o: u64) -> u64 {
    let e = cj_first(o);
    let n = 0;
    while e != TF_NONE && n < TF_IN_CAP fuel TF_IN_CAP {
        n = n + 1;
        e = cj_next(e);
    }
    return n;
}

@total fn cj_hexv(c: u64) -> u64 {
    if c >= '0' && c <= '9' {
        return c - '0';
    }
    if c >= 'a' && c <= 'f' {
        return c - 'a' + 10;
    }
    if c >= 'A' && c <= 'F' {
        return c - 'A' + 10;
    }
    return 255;
}

// The number at o: a JSON integer, or a "0x.." quantity string; TF_NONE
// when it is neither or over 64 bits.
@total fn cj_num(o: u64) -> u64 {
    let c = cj_c(o);
    if c == 34 {
        if cj_c(wadd(o, 1)) != '0' || cj_c(wadd(o, 2)) != 'x' {
            return TF_NONE;
        }
        let i = wadd(o, 3);
        let v = 0;
        let d = 0;
        while d < 17 fuel 17 {
            let h = cj_hexv(cj_c(i));
            if h == 255 {
                break;
            }
            if d == 16 {
                return TF_NONE;
            }
            v = (v << 4) | h;
            d = d + 1;
            i = wadd(i, 1);
        }
        if d == 0 || cj_c(i) != 34 {
            return TF_NONE;
        }
        return v;
    }
    if c < '0' || c > '9' {
        return TF_NONE;
    }
    let v = 0;
    let i = o;
    let d = 0;
    while d < 20 fuel 20 {
        let b = cj_c(i);
        if b < '0' || b > '9' {
            break;
        }
        if v > 1844674407370955160 {
            return TF_NONE;
        }
        v = wadd(wmul(v, 10), b - '0');
        d = d + 1;
        i = wadd(i, 1);
    }
    return v;
}

// The hex digits of the string at o ("0x" and its digits): the offset of the
// first digit (cj_hn its count), TF_NONE when it is not such a string.
var cj_hn: u64;
@total fn cj_hex(o: u64) -> u64 {
    cj_hn = 0;
    if cj_c(o) != 34 || cj_c(wadd(o, 1)) != '0' || cj_c(wadd(o, 2)) != 'x' {
        return TF_NONE;
    }
    let s = wadd(o, 3);
    let i = s;
    while i < cj_end && i < TF_IN_CAP fuel TF_IN_CAP {
        let c = tf_in8(i);
        if c == 34 {
            cj_hn = wsub(i, s);
            return s;
        }
        if cj_hexv(c) == 255 {
            return TF_NONE;
        }
        i = i + 1;
    }
    return TF_NONE;
}

// The digits of a JSON string of hex digits without "0x" (consensus_getFinalization's
// certificate): their offset, cj_hn their count; TF_NONE when it is not one.
@total fn cj_hex_bare(o: u64) -> u64 {
    cj_hn = 0;
    if cj_c(o) != 34 {
        return TF_NONE;
    }
    let s = wadd(o, 1);
    let i = s;
    while i < cj_end && i < TF_IN_CAP fuel TF_IN_CAP {
        let c = tf_in8(i);
        if c == 34 {
            cj_hn = wsub(i, s);
            return s;
        }
        if cj_hexv(c) == 255 {
            return TF_NONE;
        }
        i = i + 1;
    }
    return TF_NONE;
}

// The bytes of the hex string at o into the cap bytes at dst (an odd digit
// count is a leading zero, as for quantities): their count, TF_NONE when it
// is not a hex string or does not fit.
@total @span(dst, cap) fn cj_bytes(o: u64, dst: u64, cap: u64) -> u64 {
    let s = cj_hex(o);
    if s == TF_NONE {
        return TF_NONE;
    }
    let n = cj_hn;
    let nb = wadd(n, 1) / 2;
    if nb > cap || cap == 0 {
        return TF_NONE;
    }
    let i = 0;
    let k = 0;
    if n % 2 == 1 {
        if nb == 0 {
            return TF_NONE;
        }
        store8(dst, cj_hexv(cj_c(s)) & 15);
        i = 1;
        k = 1;
    }
    while k < nb && i < n && k < TF_IN_CAP fuel TF_IN_CAP {
        let hi = cj_hexv(cj_c(wadd(s, i))) & 15;
        let lo = cj_hexv(cj_c(wadd(s, wadd(i, 1)))) & 15;
        if k >= cap {
            break;
        }
        store8(dst + k, hi * 16 + lo);
        i = i + 2;
        k = k + 1;
    }
    return nb;
}

// The value of the batch response's element whose "id" is id: its
// "result" (TF_NONE when the element is missing, has none or it is null).
var cj_k_id: [u8; 2] = "id";
var cj_k_result: [u8; 6] = "result";
@total fn cj_result(root: u64, id: u64) -> u64 {
    let e = cj_first(root);
    let it = 0;
    while e != TF_NONE && it < TF_IN_CAP fuel TF_IN_CAP {
        it = it + 1;
        if cj_num(cj_get(e, bufaddr(cj_k_id), 2)) == id {
            let r = cj_get(e, bufaddr(cj_k_result), 6);
            if r == TF_NONE || cj_c(r) == 'n' {
                return TF_NONE;
            }
            return r;
        }
        e = cj_next(e);
    }
    return TF_NONE;
}
