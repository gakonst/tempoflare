// Trace compaction (build after rt.tl): the v3 trace's delta replies.
//
// A recorded session repeats CELLS, EXTERNS and EXTERNS2 every step, and
// their replies are mostly the previous reply again (the whole state, or
// every extern cell). In a "TLORTRC3" trace an OK reply to one of those
// requests may be written as status 3, DELTA: its words are (index, value)
// pairs, and the reply is the previous OK reply to the same request kind
// with word index replaced by value for each pair (same length). Only
// traces carry DELTA; tl-ref never sends it.
//
// tc_dec expands what a reader read; tc_enc chooses what a writer writes.
// Each keeps its own previous replies, so one program may do both. Their
// frames w are spans of TC_FW words (TC_FW * 32 bytes).

const TC_FW = 196608;
const TC_FW4 = 786432;
const TC_FWB = 6291456;
const TC_DELTA = 3;
const TC_MAGIC3 = 0x33435254524f4c54; // "TLORTRC3"

var tc_dn: [u64; 3];
var tc_en: [u64; 3];
// The previous replies per request kind (3 frames each) and the DELTA
// being written.
var tc_dwb: [u8; 18874368];
var tc_ewb: [u8; 18874368];
var tc_owb: [u8; TC_FWB];
var tc_tag: u64;
var tc_n: u64;
var tc_w: u64;
// 1 when tc_enc's frame is the DELTA at tc_obuf(), 0 when it is w.
var tc_delta: u64;
var tc_bad: u64;

@total fn tc_init() -> u64 {
    return 0;
}

@total @span(return, TC_FWB) fn tc_obuf() -> u64 {
    return bufaddr(tc_owb);
}

// 0, 1, 2 for CELLS, EXTERNS, EXTERNS2; 3 for every other request.
@total fn tc_slot(rq: u64) -> u64 {
    if rq == 3 {
        return 0;
    }
    if rq == 4 {
        return 1;
    }
    if rq == 16 {
        return 2;
    }
    return 3;
}

// The previous decoded / encoded reply of kind s < 3.
@total @span(return, TC_FWB) fn tc_dprev(s: u64) -> u64 {
    if s >= 3 {
        rt_fatal(2);
        return bufaddr(tc_dwb);
    }
    return bufaddr(tc_dwb) + s * TC_FWB;
}

@total @span(return, TC_FWB) fn tc_eprev(s: u64) -> u64 {
    if s >= 3 {
        rt_fatal(2);
        return bufaddr(tc_ewb);
    }
    return bufaddr(tc_ewb) + s * TC_FWB;
}

// Bytes d[0..nb] = s[0..nb], 8 at a time (nb a multiple of 8).
@total @span(d, nb, s, nb) @pre(nb <= TC_FWB) fn tc_copy_b(d: u64, s: u64, nb: u64) -> u64 {
    if nb > TC_FWB {
        rt_fatal(2);
        return 0;
    }
    let i = 0;
    while i < nb fuel TC_FW4 {
        if nb - i < 8 {
            break;
        }
        store64(d + i, load64(s + i));
        i = i + 8;
    }
    return 0;
}

// Words d[0..n] = s[0..n] of two frames.
@total @span(d, TC_FWB, s, TC_FWB) @pre(n <= TC_FW) fn tc_copy(d: u64, s: u64, n: u64) -> u64 {
    if n > TC_FW {
        rt_fatal(2);
        return 0;
    }
    tc_copy_b(d, s, n * 32);
    return 0;
}

// Word i of a, word j of b: equal.
@total @span(a, TC_FWB, b, TC_FWB) fn tc_same(a: u64, i: u64, b: u64, j: u64) -> u64 {
    if i >= TC_FW || j >= TC_FW {
        rt_fatal(2);
        return 0;
    }
    let x = a + i * 32;
    let y = b + j * 32;
    return load64(x) == load64(y) && load64(x + 8) == load64(y + 8) && load64(x + 16) == load64(y + 16) && load64(x + 24) == load64(y + 24);
}

// Word d of a = word s of b.
@total @span(a, TC_FWB, b, TC_FWB) fn tc_word(a: u64, d: u64, b: u64, s: u64) -> u64 {
    if d >= TC_FW || s >= TC_FW {
        rt_fatal(2);
        return 0;
    }
    tc_copy_b(a + d * 32, b + s * 32, 32);
    return 0;
}

// Limb j of word i of w.
@total @span(w, TC_FWB) fn tc_limb(w: u64, i: u64, j: u64) -> u64 {
    if i >= TC_FW || j >= 4 {
        rt_fatal(2);
        return 0;
    }
    return load64(w + i * 32 + j * 8);
}

// The reply (tag, n words at w) to request rq as read: sets tc_tag and tc_n,
// expanding a DELTA into w. tc_bad = 1 (and the reply left as read) for a
// DELTA that has no previous reply to patch, an odd length or an index out
// of range.
@total @span(w, TC_FWB) fn tc_dec(rq: u64, tag: u64, n: u64, w: u64) -> u64 {
    tc_tag = tag;
    tc_n = n;
    tc_bad = 0;
    if n > TC_FW {
        rt_fatal(2);
        return 0;
    }
    let s = tc_slot(rq);
    if s == 3 {
        if tag == TC_DELTA {
            tc_bad = 1;
        }
        return 0;
    }
    let p = tc_dprev(s);
    if tag == 0 {
        tc_copy(p, w, n);
        tc_dn[s] = n;
        return 0;
    }
    if tag != TC_DELTA {
        return 0;
    }
    let m = tc_dn[s];
    if n % 2 != 0 || m == 0 || m > TC_FW {
        tc_bad = 1;
        return 0;
    }
    let i = 0;
    while i < n fuel TC_FW {
        let idx = tc_limb(w, i, 0);
        if tc_limb(w, i, 1) != 0 || tc_limb(w, i, 2) != 0 || tc_limb(w, i, 3) != 0 || idx >= m {
            tc_bad = 1;
            return 0;
        }
        i = i + 2;
    }
    i = 0;
    while i < n fuel TC_FW {
        tc_word(p, tc_limb(w, i, 0), w, i + 1);
        i = i + 2;
    }
    tc_copy(w, p, m);
    tc_tag = 0;
    tc_n = m;
    return 0;
}

// The frame to write for the reply (tag, n words at w) to request rq: sets
// tc_tag, tc_n and tc_w (w itself, or tc_obuf() holding a DELTA's pairs when
// fewer than half the words changed since the previous OK reply; tc_delta
// says which).
@total @span(w, TC_FWB) fn tc_enc(rq: u64, tag: u64, n: u64, w: u64) -> u64 {
    tc_tag = tag;
    tc_n = n;
    tc_w = w;
    tc_delta = 0;
    if n > TC_FW {
        rt_fatal(2);
        return 0;
    }
    let s = tc_slot(rq);
    if s == 3 || tag != 0 {
        return 0;
    }
    let p = tc_eprev(s);
    if tc_en[s] != n || n == 0 {
        tc_copy(p, w, n);
        tc_en[s] = n;
        return 0;
    }
    let d = 0;
    let i = 0;
    while i < n fuel TC_FW {
        if !tc_same(p, i, w, i) && d < TC_FW {
            d = d + 1;
        }
        i = i + 1;
    }
    if d * 2 >= n {
        tc_copy(p, w, n);
        return 0;
    }
    let o = tc_obuf();
    let k = 0;
    i = 0;
    while i < n fuel TC_FW {
        if !tc_same(p, i, w, i) {
            if k >= TC_FW / 2 {
                rt_fatal(2);
                return 0;
            }
            let q = o + k * 64;
            store64(q, i);
            store64(q + 8, 0);
            store64(q + 16, 0);
            store64(q + 24, 0);
            tc_word(o, 2 * k + 1, w, i);
            tc_word(p, i, w, i);
            k = k + 1;
        }
        i = i + 1;
    }
    tc_tag = TC_DELTA;
    tc_n = 2 * d;
    tc_w = o;
    tc_delta = 1;
    return 0;
}
@halts("a test or tool: bad input or a failed check stops it");
