// Snappy block format (google/snappy format_description.txt), the
// compression devp2p v5 applies to every message after Hello (EIP-706):
// a varint of the uncompressed length, then literals and copies.
//
// Build: net/snappy.tl YOURS.tl (+ rt.tl for arena_alloc).
// API (arena addresses):
//   sn_decode(src, n, dst, cap) -> length | U64_ALL   strict: a length
//       over cap (devp2p caps messages at 16 MiB), a copy reaching before
//       the output's start or past its end, a truncated element or a
//       total that differs from the header is refused
//   sn_len(src, n) -> the header's uncompressed length | U64_ALL
//   sn_encode(src, n, dst) -> length      dst needs sn_max(n) bytes
//   sn_max(n) -> 32 + n + n / 6
// The encoder is greedy over a 4-byte hash table (14 bits, positions of
// the current call only): literals up to 2^32, copies of 4..64 bytes with a
// 1-byte offset (tag 01) when they fit, else a 2-byte offset (tag 10);
// offsets stay under 65536, so it never emits tag 11 (the decoder takes
// all four).

const SN_HBITS = 14;
// The decoder's input: the old loop's fuel, one byte or more an iteration.
const SN_DMAX = 1099511627776;
// The encoder's input: its old varint loop ran out of fuel (trapped) past it.
const SN_EMAX = 34359738367;
// sn_max's argument: 32 + n + n / 6 stays far from 2^64.
const SN_MMAX = 1152921504606846976;
var sn_tab: [u64; 16384];
var sn_hlen: u64;

fn sn_max(n: u64) -> u64 {
    if n > SN_MMAX {
        // no buffer comes near it (the sum below overflows only past 2^63)
        rt_fatal(70);
        return 0;
    }
    return 32 + n + n / 6;
}

// The varint at src[0..n]: value in sn_v, its byte count returned (0 bad).
@range(4294967295) @untrusted var sn_v: u64;
@span(src, n) fn sn_varint(src: u64, n: u64) -> u64 {
    let v = 0;
    let i = 0;
    while i < n && i < 5 fuel 5 {
        let b = mem_ld8(src, n, i);
        v = v | ((b & 127) << (7 * i));
        i = i + 1;
        if b < 128 {
            if v > 4294967295 {
                return 0;
            }
            sn_v = v;
            return i;
        }
    }
    return 0;
}

@span(src, n) fn sn_len(src: u64, n: u64) -> Len {
    if sn_varint(src, n) == 0 {
        return U64_ALL;
    }
    return sn_v;
}

// ln bytes from the span (s, sn) at si to the span (d, dn) at di, both
// inside their spans (the callers checked); byte at a time from the front,
// so a copy within one buffer whose source is behind repeats the pattern.
@span(d, dn, s, sn) fn sn_move(d: u64, dn: u64, di: u64, s: u64, sn: u64, si: u64, ln: u64) -> u64 {
    if ln > 4294967296 {
        // the old copy loops ran out of fuel (trapped)
        rt_fatal(70);
        return 0;
    }
    if di > dn || si > sn || ln > dn - di || ln > sn - si {
        // the callers' checks keep both ranges inside their spans
        rt_fatal(70);
        return 0;
    }
    return sn_mv(d + di, dn - di, s + si, sn - si, ln);
}

// ln bytes from (s, sn) to (d, dn), front to back; ln <= dn and ln <= sn
// (sn_move checked), so the k < dn and k < sn tests never end the loop early.
@span(d, dn, s, sn) fn sn_mv(d: u64, dn: u64, s: u64, sn: u64, ln: u64) -> u64 {
    let k = 0;
    while k < ln && k < dn && k < sn fuel 4294967296 {
        mem_st8(d, dn, k, mem_ld8(s, sn, k) & 255);
        k = k + 1;
    }
    return 0;
}

@span(src, n, dst, cap) fn sn_decode(src: u64, n: u64, dst: u64, cap: u64) -> u64 {
    if n > SN_DMAX {
        return U64_ALL;
    }
    let h = sn_varint(src, n);
    if h == 0 || sn_v > cap {
        return U64_ALL;
    }
    let total = sn_v;
    let i = h;
    let o = 0;
    // it counts iterations; each takes a byte or more, so it < n always
    let it = 0;
    while i < n && it < SN_DMAX fuel 1099511627776 {
        it = it + 1;
        let t = mem_ld8(src, n, i) & 255;
        i = i + 1;
        let kind = t & 3;
        if kind == 0 {
            let ln = (t >> 2) + 1;
            if ln > 60 {
                let nb = ln - 60;
                if i + nb > n {
                    return U64_ALL;
                }
                ln = 0;
                let k = 0;
                while k < nb && k < 4 fuel 4 {
                    ln = ln | (sn_byte(src, n, i + k) << (8 * k));
                    k = k + 1;
                }
                if ln > 4294967295 {
                    // four bytes hold no more
                    return U64_ALL;
                }
                ln = ln + 1;
                i = i + nb;
            }
            let no = sn_add(o, ln);
            if sn_add(i, ln) > n || no > total {
                return U64_ALL;
            }
            sn_move(dst, cap, o, src, n, i, ln);
            i = sn_add(i, ln);
            o = no;
        } else {
            let ln = 0;
            let off = 0;
            if kind == 1 {
                if i + 1 > n {
                    return U64_ALL;
                }
                ln = 4 + ((t >> 2) & 7);
                off = ((t >> 5) << 8) | sn_byte(src, n, i);
                i = i + 1;
            } else {
                if kind == 2 {
                    if i + 2 > n {
                        return U64_ALL;
                    }
                    off = sn_byte(src, n, i) | (sn_byte(src, n, i + 1) << 8);
                    i = i + 2;
                } else {
                    if i + 4 > n {
                        return U64_ALL;
                    }
                    off = sn_byte(src, n, i) | (sn_byte(src, n, i + 1) << 8) | (sn_byte(src, n, i + 2) << 16) | (sn_byte(src, n, i + 3) << 24);
                    i = i + 4;
                }
                ln = (t >> 2) + 1;
            }
            let no = sn_add(o, ln);
            if off == 0 || off > o || no > total {
                return U64_ALL;
            }
            // byte at a time: an overlapping copy repeats the pattern
            sn_move(dst, cap, o, dst, cap, o - off, ln);
            o = no;
        }
    }
    if o != total {
        return U64_ALL;
    }
    return total;
}

// a + b (halts on overflow, as the old trap did).
fn sn_add(a: u64, b: u64) -> u64 {
    let s = wadd(a, b);
    if s < a {
        rt_fatal(70);
        return 0;
    }
    return s;
}

// Byte p of the span (src, n); the callers checked p < n.
@span(src, n) fn sn_byte(src: u64, n: u64, p: u64) -> u64 {
    if p >= n {
        return 0;
    }
    return mem_ld8(src, n, p) & 255;
}

// The literal src[s..e) at dst[o..), its tag and length first.
@span(src, n, dst, m) fn sn_lit(src: u64, n: u64, s: u64, e: u64, dst: u64, m: u64, o: u64) -> u64 {
    if e == s {
        return o;
    }
    let all = sn_sub(e, s);
    let ln = sn_sub(all, 1);
    if ln < 60 {
        o = sn_put(dst, m, o, ln << 2);
    } else {
        let nb = 1;
        while nb < 4 && (ln >> (8 * nb)) != 0 fuel 4 {
            nb = nb + 1;
        }
        if (ln >> (8 * nb)) != 0 {
            // the old loop ran out of fuel (trapped) on a literal of 2^32 bytes
            rt_fatal(70);
            return 0;
        }
        o = sn_put(dst, m, o, (59 + nb) << 2);
        let k = 0;
        while k < nb fuel 4 {
            o = sn_put(dst, m, o, (ln >> (8 * k)) & 255);
            k = k + 1;
        }
    }
    sn_move(dst, m, o, src, n, s, all);
    return sn_add(o, all);
}

// One copy element of 4..64 bytes at offset off (< 65536).
@span(dst, m) fn sn_copy(dst: u64, m: u64, o: u64, off: Len, ln: u64) -> u64 {
    if ln < 4 || ln > 64 || off >= 65536 {
        // the encoder never makes such a copy
        rt_fatal(70);
        return 0;
    }
    if ln <= 11 && off < 2048 {
        o = sn_put(dst, m, o, 1 | ((ln - 4) << 2) | ((off >> 8) << 5));
        return sn_put(dst, m, o, off & 255);
    }
    o = sn_put(dst, m, o, 2 | ((ln - 1) << 2));
    o = sn_put(dst, m, o, off & 255);
    return sn_put(dst, m, o, off >> 8);
}

// The byte v at dst[o] of the span (dst, m), o + 1 returned; sn_max sized
// the span for every element the encoder writes.
@span(dst, m) @pre(v <= 255) fn sn_put(dst: u64, m: u64, o: u64, v: u64) -> u64 {
    if o >= m {
        rt_fatal(70);
        return 0;
    }
    mem_st8(dst, m, o, v);
    return o + 1;
}

// a - b, b <= a (the callers keep it so).
fn sn_sub(a: u64, b: u64) -> u64 {
    if b > a {
        rt_fatal(70);
        return 0;
    }
    return wsub(a, b);
}

// The little-endian word at src[p..p+4), p + 4 <= n.
@span(src, n) fn sn_ld32(src: u64, n: u64, p: u64) -> u64 {
    return sn_byte(src, n, p) | (sn_byte(src, n, sn_add(p, 1)) << 8) | (sn_byte(src, n, sn_add(p, 2)) << 16) | (sn_byte(src, n, sn_add(p, 3)) << 24);
}

// dst maps m >= sn_max(n) bytes; halts if it is shorter.
@span(src, n, dst, m) fn sn_encode(src: u64, n: u64, dst: u64, m: u64) -> u64 {
    if n > SN_EMAX {
        rt_fatal(70);
        return 0;
    }
    let mx = sn_max(n);
    if mx > m {
        rt_fatal(70);
        return 0;
    }
    return sn_encode_s(src, n, dst, mx);
}

// sn_encode into byte off of (dst, dl).
@span(src, n, dst, dl) fn sn_encode_at(src: u64, n: u64, dst: u64, dl: u64, off: Off) -> u64 {
    if off > dl {
        rt_fatal(70);
        return 0;
    }
    return sn_encode(src, n, dst + off, dl - off);
}

@span(src, n, dst, m) fn sn_encode_s(src: u64, n: u64, dst: u64, m: u64) -> u64 {
    let o = 0;
    let v = n;
    let k = 0;
    while v >= 128 && k < 5 fuel 5 {
        o = sn_put(dst, m, o, (v & 127) | 128);
        v = v >> 7;
        k = k + 1;
    }
    o = sn_put(dst, m, o, v & 127);
    let i = 0;
    while i < 16384 fuel 16384 {
        sn_tab[i] = 0;
        i = i + 1;
    }
    let lit = 0;
    i = 0;
    // it counts iterations; each moves i on, so it <= i < n always
    let it = 0;
    while sn_add(i, 4) <= n && it < SN_EMAX fuel 1099511627776 {
        it = it + 1;
        let w = sn_ld32(src, n, i);
        let hs = ((w * 0x1e35a7bd) & 4294967295) >> (32 - SN_HBITS);
        let cand = sn_tab[hs];
        sn_tab[hs] = sn_add(i, 1);
        let m4 = 0;
        // c = cand - 1, a position before i (sn_tab holds positions + 1)
        let c = wsub(cand, 1);
        if cand != 0 && c < i && wsub(i, c) < 65536 {
            if sn_ld32(src, n, c) == w {
                m4 = 4;
                while m4 < SN_EMAX && sn_add(i, m4) < n && sn_byte(src, n, sn_add(c, m4)) == sn_byte(src, n, sn_add(i, m4)) fuel 1099511627776 {
                    m4 = m4 + 1;
                }
                o = sn_lit(src, n, lit, i, dst, m, o);
                let off = wsub(i, c);
                let left = m4;
                let ic = 0;
                while left > 0 && ic < SN_EMAX fuel 1099511627776 {
                    ic = ic + 1;
                    let ln = left;
                    if left > 64 {
                        ln = 64;
                        if left - 64 < 4 {
                            ln = 60;
                        }
                    }
                    o = sn_copy(dst, m, o, off, ln);
                    left = sn_sub(left, ln);
                }
                i = sn_add(i, m4);
                lit = i;
            }
        }
        if m4 == 0 {
            i = sn_add(i, 1);
        }
    }
    return sn_lit(src, n, lit, n, dst, m, o);
}

@deterministic;
