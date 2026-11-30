// Command-line helpers for src-tl/net drivers (after rt.tl, lib/mem.tl and
// sys.tl).
//   na_hex_s(i, dst, dn) -> bytes argument i as hex into dn bytes ("-" is empty)
//   na_hex_key(i, dst, dn)  na_hex_s for a secret key (decoded as a secret)
//   na_hexd(c) / na_hexc(d) / na_unhex(s, n, dst, dn)   branch-free hex digits
//   na_num(i) -> u64              decimal argument i
//   na_ip(i) -> u32 a.b.c.d as (a<<24)|(b<<16)|(c<<8)|d
//   na_eputs(s, n) / na_enum(v) / na_eflush()   diagnostics on stderr

// na_unhex's answer for text that is not hex
const NA_NOTHEX = 18446744073709551615;

var na_a: [u8; 4096];
var na_e: [u8; 4096];
// The world seam of the arguments (tl0c/det.tl).
world net_args { env: na_arg; }

@range(4096) var na_en: u64;
// na_enum's digits, the last one at na_dg[19]
var na_dg: [u8; 20];

// Argument i into na_a: its length (at most 4095).
@trusted("argv: copies argument i into na_a[0..4095)") fn na_arg(i: u64) -> u64 {
    return argv(i, na_a, 0, 4095);
}

// Hex digit c (a byte), branch-free (key text goes through it: no branch or
// table index on c). Bits 0-7: its value ('0'-'9', 'a'-'f', 'A'-'F'; any
// other byte from '0' up decodes as before, c - 48 less 7 from 'A' and 32
// more from 'a'); bit 8: c is below '0' (na_unhex halts on it, as the old
// per-digit check did); bit 9: c is not a hex digit (dw_unhex rejects it).
fn na_hexd(c: u64) -> u64 {
    let lo0 = wsub(c, 48) >> 63;
    let ge58 = 1 ^ (wsub(c, 58) >> 63);
    let ge65 = wsub(64, c) >> 63;
    let ge71 = 1 ^ (wsub(c, 71) >> 63);
    let ge97 = wsub(96, c) >> 63;
    let ge103 = 1 ^ (wsub(c, 103) >> 63);
    let ok = ((1 ^ lo0) & (1 ^ ge58)) | (ge65 & (1 ^ ge71)) | (ge97 & (1 ^ ge103));
    let v = wsub(wsub(wsub(c, 48), wmul(ge65, 7)), wmul(ge97, 32)) & 255;
    return v | (lo0 << 8) | ((1 ^ ok) << 9);
}

// The lowercase hex digit of d (0..15), branch-free: d + '0', plus 39 past 9.
fn na_hexc(d: u64) -> u64 {
    return wadd(wadd(d & 15, 48), (wsub(9, d & 15) >> 63) * 39);
}

// The n hex digits at s decoded into dst (dn bytes), branch-free in the
// digits: the bytes written, or NA_NOTHEX (2^64 - 1) when a digit is below '0' (the bits
// of every digit ORed, turned into an all-ones mask without a branch); the
// caller refuses that.
@span(s, n, dst, dn) @pre(dn <= 1048576) fn na_unhex(s: u64, n: u64, dst: u64, dn: u64) -> u64 {
    let bad = 0;
    let k = 0;
    let q = 0;
    while k < dn && q < n fuel 1048576 {
        let q1 = q + 1;
        if q1 >= n {
            break;
        }
        let hi = na_hexd(mem_ld8(s, n, q));
        let lo = na_hexd(mem_ld8(s, n, q1));
        bad = bad | hi | lo;
        mem_st8(dst, dn, k, ((hi & 15) * 16 + (lo & 255)) & 255);
        k = k + 1;
        q = q + 2;
    }
    return k | wsub(0, (bad >> 8) & 1);
}

// v * 10 + c - 48 (a decimal digit c appended to v); halts where that
// trapped (and within 255 of 2^64).
fn na_dec(v: u64, c: u64) -> u64 {
    if v <= 1844674407370955161 && c <= 255 {
        let t = v * 10;
        if t <= 18446744073709551360 {
            let u = t + c;
            if u >= 48 {
                return u - 48;
            }
        }
    }
    rt_fatal(70);
    return 0;
}

// na_hex into dst, a span of dn bytes (an argument longer than it halts).
@span(dst, dn) fn na_hex_s(i: u64, dst: u64, dn: u64) -> u64 {
    let n = na_arg(i);
    if n > 4095 {
        rt_fatal(70);
        return 0;
    }
    if n == 1 && na_a[0] == 45 {
        return 0;
    }
    return na_hex_n(mem_sl(bufaddr(na_a), 4096, 0, n), n, dst, dn);
}

// na_hex_s for a secret key (a signing key): argument i decoded by
// na_unhex_key, where its text is a declared secret.
@span(dst, dn) fn na_hex_key(i: u64, dst: u64, dn: u64) -> u64 {
    let n = na_arg(i);
    if n > 4095 {
        rt_fatal(70);
        return 0;
    }
    return na_unhex_key(mem_sl(bufaddr(na_a), 4096, 0, n), n, dst, dn);
}

// na_hex_n on a key's text (n bytes at s): the text is secret, so the
// decode is held to the constant-time rules (crypto/cttaint.tl).
// ct-secret: s
@span(s, n, dst, dn) fn na_unhex_key(s: u64, n: u64, dst: u64, dn: u64) -> u64 {
    return na_hex_n(s, n, dst, dn);
}

// The n / 2 bytes of the hex text at s (n bytes) into dst (dn bytes): their
// count; halts when they are more than dn (the argument is longer than dst)
// or a digit is not hex (a bad command-line argument).
@span(s, n, dst, dn) fn na_hex_n(s: u64, n: u64, dst: u64, dn: u64) -> u64 {
    let u = NA_NOTHEX;
    if n / 2 <= dn && dn <= 1048576 {
        u = na_unhex(s, n, dst, dn);
    }
    if u > dn {
        rt_fatal(70);
        return 0;
    }
    return u;
}

fn na_num(i: u64) -> u64 {
    let n = na_arg(i);
    if n > 4095 {
        rt_fatal(70);
        return 0;
    }
    let v = 0;
    let k = 0;
    while k < n fuel 4096 {
        if k == 32 {
            // the old loop's fuel ran out
            rt_fatal(70);
            return 0;
        }
        v = na_dec(v, na_a[k]);
        k = k + 1;
    }
    return v;
}

fn na_ip(i: u64) -> u64 {
    let n = na_arg(i);
    if n > 4095 {
        rt_fatal(70);
        return 0;
    }
    let ip = 0;
    let part = 0;
    let k = 0;
    while k < n fuel 4096 {
        if k == 32 {
            // the old loop's fuel ran out
            rt_fatal(70);
            return 0;
        }
        if na_a[k] == 46 {
            ip = (ip << 8) | part;
            part = 0;
        } else {
            part = na_dec(part, na_a[k]);
        }
        k = k + 1;
    }
    return (ip << 8) | part;
}

@trusted("write(2) of na_e[0..n), n <= 4096") fn na_write(n: u64) -> u64 {
    write(2, na_e, 0, n);
    return 0;
}

fn na_eflush() -> u64 {
    na_write(na_en);
    na_en = 0;
    return 0;
}

fn na_eput(c: u64) -> u64 {
    if na_en == 4096 {
        na_eflush();
    }
    let n = na_en;
    if n < 4096 && c <= 255 {
        na_e[n] = c;
        na_en = n + 1;
        return 0;
    }
    // the byte store trapped
    rt_fatal(70);
    return 0;
}

// s, n bytes, up to its first NUL (or all n).
@span(s, n) @pre(n <= 4096) fn na_eputs(s: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 4096 {
        let c = mem_ld8(s, n, i);
        if c == 0 {
            return 0;
        }
        na_eput(c);
        i = i + 1;
    }
    return 0;
}

fn na_enum(v: u64) -> u64 {
    let x = v;
    let k = 0;
    while k < 20 fuel 20 {
        na_dg[19 - k] = 48 + x % 10;
        x = x / 10;
        k = k + 1;
        if x == 0 {
            break;
        }
    }
    if k > 20 {
        rt_fatal(70);
        return 0;
    }
    let j = 20 - k;
    while j < 20 fuel 20 {
        na_eput(na_dg[j]);
        j = j + 1;
    }
    return 0;
}

@deterministic;
