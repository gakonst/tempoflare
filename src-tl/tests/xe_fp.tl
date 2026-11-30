// tests/xe_fp: general-tier footprints end to end (src-tl/xe/xe_adm.tl
// xe_adm_fps, src-tl/xe/xe_fp.tl xfp_intern; docs/engine/xe_state_iface.md
// "Footprints"). Admission's seam xe_adm_fpc answers from node/import.tl's
// imp_fp_call entries for each call the test makes, read on stdin
// (tests/xe/fp_ref.txt: "F <to> <sender> <input bytes> <input> <entries or
// N> <entries>" lines, which tests/xe/fp.sh checks against imp_fp_call
// itself through src-tl/tests/xe_fp_ref.tl); with nothing on stdin and no
// argument it prints the calls it makes ("Q <to> <sender> <input>") instead
// and stops after part 1 (with an argument, no reference fails). A call the file lacks fails. Regions XM_R_RECS, XM_R_FP and the
// key table are planned and mapped as the node's admission and leader would
// (xm_open, xs_open).
//   1. 0x76 single calls of a TIP-20's spec-defined ops (transfer,
//      transferWithMemo, transferFrom, mint, burn, approve), each admitted
//      as the general tier (its token's policy not ALLOW_ALL), get a slot
//      whose count and entries equal imp_fp_call's for the same call (to,
//      sender, input: the walk found the call); a
//      call to another address, two calls, a call with a value, an unknown
//      selector and a short input get XR_FP_NONE, and a hot record keeps
//      its word.
//   2. The leader (the key table's owner) interns each slot: the kids'
//      entries hold exactly the footprint's (account, slot) keys, the flag
//      byte rides with each kid, and the block's array lists them per
//      record; a record without a footprint counts as none.
//   3. Slot accounting: XFP_NS footprints fill every slot, the next general
//      record gets XR_FP_NONE (counted full), a finalized and a dropped ref
//      give theirs back, and the next records take them.
//   4. The kids' lifecycle (xfp_keep, xfp_fin; xe_st.tl's epoch rule) on
//      part 2's block: sealed as block 5, each kid freed once with 5;
//      finalized up to 4, nothing comes back; the next block interns one
//      record's keys again (revived: the same kids, no new key); finalized
//      up to 5, only the kids not revived come back (and leave the index);
//      a block never sealed has its kids freed by the next xfp_begin.
//   5. The table full: synthetic footprints until an intern stops short
//      (keys and the full count as before); sealed and finalized, every kid
//      comes back, and a steady-state block of 4,096 new keys interned,
//      sealed and finalized takes no page fault (xe_mem's fault meter).
// Prints "xe_fp ok ..." and exits 0, or "xe_fp FAIL <n>" and exits n.

const XT_NOW = 1000;
const XT_RAWN = 1048576;             // the raw arena
const XT_B = 256;                    // records a batch

var xt_recs: [u8; 65536];            // a batch's records (XT_B x XR_SZ)
var xt_raw: [u8; 1048576];           // their raw bytes
var xt_rawp: u64;
var xt_out: [u8; 1024];              // admitted refs (u32)
var xt_bb: [u8; 4096];               // RLP scratch: 4 buffers of 1024 bytes
var xt_bn: [u64; 4];
var xt_in: [u8; 256];                // a call's input
@range(256) var xt_inl: u64;
var xt_snd: [u8; 20];
var xt_tok: [u8; 20];
var xt_oth: [u8; 20];
var xt_exp: [u8; 6144];              // imp_fp_call's entries
var xt_rid: u64;                     // replay hash counter
var xt_ref: [u64; 64];               // case refs
var xt_case_n: [u64; 64];            // their expected entry counts (XFP_NONE: none)
var xt_q: u64;                       // 1: no reference on stdin, print the calls made
var xt_vary: u64;                    // 1: each record's sender differs (its last byte the replay counter's)
// imp_fp_call's answers (stdin) or the calls made (xt_q): to, sender, input, count, entries
var xt_qto: [u8; 640];
var xt_qsn: [u8; 640];
var xt_qil: [u64; 32];
var xt_qin: [u8; 8192];
var xt_qm: [u64; 32];
var xt_qe: [u8; 32768];
@range(32) var xt_qn: u64;
var xt_p: u64;                       // the stdin parser's position
var xt_k1: [u8; 384];                // part 4: a block's distinct kids
var xt_k2: [u8; 384];
var xt_frec: [u8; 256];              // part 5: a synthetic general record

@total fn xt_fail(c: u64) -> ! {
    put('x'); put('e'); put('_'); put('f'); put('p'); put(' ');
    put('F'); put('A'); put('I'); put('L'); put(' ');
    put_num(c);
    put(10);
    flush();
    exit(c & 255);
    return 0;
}

// ---- RLP into buffer k (0..3) ----

@total fn xt_b1(k: u64, b: u64) -> u64 {
    let j = k & 3;
    let n = xt_bn[j];
    if n >= 1024 {
        return xt_fail(90);
    }
    xt_bb[1024 * j + n] = b & 255;
    xt_bn[j] = n + 1;
    return 0;
}

@span(s, n) fn xt_str(k: u64, s: u64, n: u64) -> u64 {
    if n == 1 && load8(s) < 0x80 {
        return xt_b1(k, load8(s));
    }
    if n < 56 {
        xt_b1(k, 0x80 + n);
    } else {
        xt_b1(k, 0xb8);
        xt_b1(k, n);
    }
    let i = 0;
    while i < n && i < 1024 fuel 1024 {
        xt_b1(k, load8(s + i));
        i = i + 1;
    }
    return 0;
}

@total fn xt_uint(k: u64, v: u64) -> u64 {
    if v == 0 {
        return xt_b1(k, 0x80);
    }
    if v < 0x80 {
        return xt_b1(k, v);
    }
    let l = 0;
    let t = v;
    while t != 0 && l < 8 fuel 8 {
        l = l + 1;
        t = t >> 8;
    }
    xt_b1(k, 0x80 + l);
    while l > 0 fuel 8 {
        l = l - 1;
        xt_b1(k, (v >> (8 * l)) & 255);
    }
    return 0;
}

// Buffer s as one list item appended to buffer d; s emptied.
@total fn xt_wrap(d: u64, s: u64) -> u64 {
    let j = s & 3;
    let n = xt_bn[j];
    if n < 56 {
        xt_b1(d, 0xc0 + n);
    } else if n < 256 {
        xt_b1(d, 0xf8);
        xt_b1(d, n);
    } else {
        xt_b1(d, 0xf9);
        xt_b1(d, n >> 8);
        xt_b1(d, n & 255);
    }
    let i = 0;
    while i < n && i < 1024 fuel 1024 {
        xt_b1(d, xt_bb[1024 * j + i]);
        i = i + 1;
    }
    xt_bn[j] = 0;
    return 0;
}

// ---- calldata ----

@total fn xt_sel(s: u64) -> u64 {
    let i = 0;
    while i < 256 fuel 256 {
        xt_in[i] = 0;
        i = i + 1;
    }
    xt_in[0] = (s >> 24) & 255;
    xt_in[1] = (s >> 16) & 255;
    xt_in[2] = (s >> 8) & 255;
    xt_in[3] = s & 255;
    xt_inl = 4;
    return 0;
}

// An address word (left-padded).
@span(a, 20) fn xt_waddr(a: u64) -> u64 {
    let o = xt_inl;
    if o > 224 {
        return xt_fail(91);
    }
    let i = 0;
    while i < 20 fuel 20 {
        xt_in[o + 12 + i] = load8(a + i);
        i = i + 1;
    }
    xt_inl = o + 32;
    return 0;
}

@total fn xt_wnum(v: u64) -> u64 {
    let o = xt_inl;
    if o > 224 {
        return xt_fail(92);
    }
    let i = 0;
    while i < 8 fuel 8 {
        xt_in[o + 31 - i] = (v >> (8 * i)) & 255;
        i = i + 1;
    }
    xt_inl = o + 32;
    return 0;
}

// ---- transactions and records ----

// A call [to, value, input] into buffer 1 (the calls list's payload).
@span(to, 20) fn xt_call(to: u64, value: u64) -> u64 {
    xt_str(2, to, 20);
    xt_uint(2, value);
    xt_str(2, bufaddr(xt_in), xt_inl);
    return xt_wrap(1, 2);
}

// The 0x76 transaction around buffer 1's calls into the raw arena: its
// offset (length in xt_bn[0]).
@total fn xt_tx() -> u64 {
    xt_uint(3, 1337);
    xt_uint(3, 1);
    xt_uint(3, 1000);
    xt_uint(3, 100000);
    xt_wrap(3, 1);
    xt_b1(3, 0xc0);                      // access list
    xt_b1(3, 0xa0);                      // nonce key: 32 bytes of 0xff
    let i = 0;
    while i < 32 fuel 32 {
        xt_b1(3, 0xff);
        i = i + 1;
    }
    xt_uint(3, 0);                       // nonce
    xt_uint(3, XT_NOW + 100);            // valid_before
    xt_uint(3, 0);                       // valid_after
    xt_b1(3, 0x80);                      // fee token
    xt_b1(3, 0x80);                      // fee payer signature
    xt_b1(3, 0xc0);                      // authorization list
    xt_b1(3, 0xb8);                      // signature: 65 bytes
    xt_b1(3, 65);
    i = 0;
    while i < 65 fuel 65 {
        xt_b1(3, 7);
        i = i + 1;
    }
    xt_bn[0] = 0;
    xt_b1(0, 0x76);
    xt_wrap(0, 3);
    let n = xt_bn[0];
    let o = xt_rawp;
    if n > 512 || o > XT_RAWN - 1024 {
        return xt_fail(93);
    }
    let j = 0;
    while j < n && j < 1024 fuel 1024 {
        xt_raw[o + j] = xt_bb[j];
        j = j + 1;
    }
    xt_rawp = o + n;
    return o;
}

// Record i of the batch for the transaction at raw offset o, n bytes, its
// token tok (the hot shape's word: xe_adm_hot's verdict decides the tier).
@span(tok, 20) fn xt_rec(i: u64, o: u64, n: u64, tok: u64) -> u64 {
    if i >= XT_B {
        return xt_fail(94);
    }
    let r = bufaddr(xt_recs) + XR_SZ * i;
    let w = 0;
    while w < 32 fuel 32 {
        store64(r + 8 * w, 0);
        w = w + 1;
    }
    xr_set_idx(r, XR_NOIDX, XR_NOIDX);
    xr_set_colf(r, XR_NOCOL, XR_NOCOL, XR_F_HOT | XR_F_SENDER | (XR_K_TRANSFER << XR_K_SHIFT));
    store64(r + XR_GAS, 100000);
    store64(r + XR_VB, XT_NOW + 100);
    store64(r + XR_MAXFEE, 1000);
    xr_set_len(r, n, 21000);
    store64(r + XR_RAW, o);
    xt_rid = wadd(xt_rid, 1);
    store64(r + XR_REPLAY, xt_rid);
    store64(r + XR_REPLAY + 8, 0x5eed);
    let k = 0;
    while k < 20 fuel 20 {
        store8(r + XR_SENDER + k, xt_snd[k]);
        store8(r + XR_TO + k, xt_oth[k]);
        store8(r + XR_TOKEN + k, load8(tok + k));
        k = k + 1;
    }
    if xt_vary == 1 {
        store8(r + XR_SENDER + 19, xt_rid & 255);
    }
    return r;
}

// Batch of m records through admission and its footprints: the refs in xt_out.
@total fn xt_admit(m: u64) -> u64 {
    if m > XT_B {
        return xt_fail(95);
    }
    let k = xe_adm_batch(bufaddr(xt_recs), m, bufaddr(xt_raw), XT_RAWN, bufaddr(xt_out));
    if k != m {
        return xt_fail(96);
    }
    xe_adm_fps(bufaddr(xt_out), k, xm_at(XM_R_FP, XFP_REGB));
    return k;
}

@total fn xt_out_ref(i: u64) -> u64 {
    if i >= XT_B {
        return xt_fail(97);
    }
    return xad_ld32(bufaddr(xt_out), XT_B, i);
}

// ---- seams (admission's, as the node's xe_seam_node.tl) ----

@span(slot, 32) fn xe_adm_seen(slot: u64) -> u64 {
    return 0;
}

@span(a, 20, out, 16) fn xe_adm_bal(a: u64, idx: u64, out: u64) -> u64 {
    store64(out, 0);
    store64(out + 8, 4611686018427387904);
    return 0;
}

@span(a, 20) fn xe_adm_idx(a: u64) -> u64 {
    return load8(a + 19) | (load8(a + 18) << 8);
}

// xe_aix.tl's find (xe_adm_one looks a sender up before it pays): every
// address has the index xe_adm_idx gives it, as before.
@span(a, 20) fn xai_find(a: u64) -> u64 {
    return xe_adm_idx(a);
}

@span(a, 20) fn xe_adm_col(a: u64) -> u64 {
    return load8(a + 19) & 3;
}

// Tokens ending in 01 run the hot kind; any other is the general tier.
@span(a, 20) fn xe_adm_hot(a: u64) -> u64 {
    return load8(a + 19) == 1;
}

@span(c20, 20, snd, 20, inp, n, out, 6144) fn xe_adm_fpc(c20: u64, snd: u64, inp: u64, n: u64, out: u64) -> u64 {
    return xt_lookup(c20, snd, inp, n, out);
}

// ---- imp_fp_call's answers ----

// The answer for (to, sender, input): its index, or 32.
@span(to, 20, snd, 20, inp, n) fn xt_find(to: u64, snd: u64, inp: u64, n: u64) -> u64 {
    let k = 0;
    while k < xt_qn && k < 32 fuel 32 {
        let same = 0;
        if xt_qil[k] == n && n <= 256 {
            same = 1;
            let i = 0;
            while i < 20 fuel 20 {
                if xt_qto[20 * k + i] != load8(to + i) || xt_qsn[20 * k + i] != load8(snd + i) {
                    same = 0;
                }
                i = i + 1;
            }
            i = 0;
            while i < n && i < 256 fuel 256 {
                if xt_qin[256 * k + i] != load8(inp + i) {
                    same = 0;
                }
                i = i + 1;
            }
        }
        if same == 1 {
            return k;
        }
        k = k + 1;
    }
    return 32;
}

// imp_fp_call(to, snd, inp, n, out) as the reference has it: its entries at
// out, the count (at most XFP_EMAX kept), or XAD_NONE. With xt_q the call
// is recorded and answered XAD_NONE.
@span(to, 20, snd, 20, inp, n, out, 6144) fn xt_lookup(to: u64, snd: u64, inp: u64, n: u64, out: u64) -> u64 {
    let k = xt_find(to, snd, inp, n);
    if xt_q == 1 {
        let q = xt_qn;
        if k == 32 && q < 32 && n <= 256 {
            let i = 0;
            while i < 20 fuel 20 {
                xt_qto[20 * q + i] = load8(to + i);
                xt_qsn[20 * q + i] = load8(snd + i);
                i = i + 1;
            }
            i = 0;
            while i < n && i < 256 fuel 256 {
                xt_qin[256 * q + i] = load8(inp + i);
                i = i + 1;
            }
            xt_qil[q] = n;
            xt_qn = q + 1;
        }
        return XAD_NONE;
    }
    if k >= 32 {
        return xt_fail(30);
    }
    let m = xt_qm[k];
    if m > XFP_EMAX {
        return XAD_NONE;
    }
    let w = 0;
    while w < 16 * m && w < 128 fuel 128 {
        store64(out + 8 * w, load64(bufaddr(xt_qe) + 1024 * k + 8 * w));
        w = w + 1;
    }
    return m;
}

@total fn xt_hex(c: u64) -> u64 {
    if c >= '0' && c <= '9' {
        return c - '0';
    }
    if c >= 'a' && c <= 'f' {
        return c - 'a' + 10;
    }
    return 16;
}

// The next token's start (spaces skipped), or len.
@total fn xt_skip() -> u64 {
    let p = xt_p;
    while p < len && p < MAX_SRC && (src[p] == ' ' || src[p] == 10) fuel 16777216 {
        p = p + 1;
    }
    xt_p = p;
    return p;
}

// A hex token into d (at most dn bytes): its bytes; 0 for "N" or none.
@span(d, dn) fn xt_rhex(d: u64, dn: u64) -> u64 {
    let p = xt_skip();
    let k = 0;
    while p < len && p < MAX_SRC - 1 && len - p >= 2 && k < dn && xt_hex(src[p]) < 16 fuel 16777216 {
        let q = p + 1;
        let hi = xt_hex(src[p]) & 15;
        let lo = xt_hex(src[q]) & 15;
        if k < dn {
            store8(d + k, (hi << 4) | lo);
        }
        p = q + 1;
        k = k + 1;
    }
    while p < len && p < MAX_SRC && src[p] != ' ' && src[p] != 10 fuel 16777216 {
        p = p + 1;
    }
    xt_p = p;
    return k;
}

// A decimal token (XAD_NONE for "N").
@total fn xt_rnum() -> u64 {
    let p = xt_skip();
    if p < len && p < MAX_SRC && src[p] == 'N' {
        xt_p = p + 1;
        return XAD_NONE;
    }
    let v = 0;
    let c = 0;
    while c < 9 && p < len && p < MAX_SRC && src[p] >= '0' && src[p] <= '9' fuel 9 {
        v = wadd(wmul(v, 10), xt_hex(src[p]) & 15);
        p = p + 1;
        c = c + 1;
    }
    xt_p = p;
    return v;
}

// The reference's F lines into the answers.
fn xt_load() -> u64 {
    xt_p = 0;
    let it = 0;
    while xt_skip() < len && xt_qn < 32 && it < 32 fuel 32 {
        it = it + 1;
        let p = xt_p;
        if p >= len || p >= MAX_SRC || src[p] != 'F' {
            return xt_fail(31);
        }
        xt_p = p + 1;
        let q = xt_qn;
        if xt_rhex(bufaddr(xt_qto) + 20 * q, 20) != 20 || xt_rhex(bufaddr(xt_qsn) + 20 * q, 20) != 20 {
            return xt_fail(32);
        }
        let n = xt_rnum();
        if n > 256 || xt_rhex(bufaddr(xt_qin) + 256 * q, 256) != n {
            return xt_fail(33);
        }
        xt_qil[q] = n;
        let m = xt_rnum();
        let eb = 0;
        if m != XAD_NONE {
            if m > XFP_EMAX {
                m = XAD_NONE;
            } else {
                eb = 128 * m;
            }
        }
        xt_qm[q] = m;
        if eb > 0 && xt_rhex(bufaddr(xt_qe) + 1024 * q, 1024) != eb {
            return xt_fail(34);
        }
        xt_qn = q + 1;
    }
    return xt_qn;
}

@total fn xt_hb(b: u64) -> u64 {
    let d = b >> 4;
    let e = b & 15;
    if d < 10 { put('0' + d); } else { put('a' + d - 10); }
    if e < 10 { put('0' + e); } else { put('a' + e - 10); }
    return 0;
}

// The calls made, as "Q <to> <sender> <input>" lines.
@total fn xt_print_q() -> u64 {
    let k = 0;
    while k < xt_qn && k < 32 fuel 32 {
        put('Q');
        put(' ');
        let i = 0;
        while i < 20 fuel 20 {
            xt_hb(xt_qto[20 * k + i]);
            i = i + 1;
        }
        put(' ');
        i = 0;
        while i < 20 fuel 20 {
            xt_hb(xt_qsn[20 * k + i]);
            i = i + 1;
        }
        put(' ');
        i = 0;
        while i < xt_qil[k] && i < 256 fuel 256 {
            xt_hb(xt_qin[256 * k + i]);
            i = i + 1;
        }
        put(10);
        k = k + 1;
    }
    flush();
    return 0;
}

// ---- checks ----

// Case c: the transaction calls (to, value) once (twice when two), its
// input xt_in; admitted as the general tier (token xt_tok) or hot (01).
@span(to, 20) fn xt_case(c: u64, to: u64, value: u64, two: u64, hot: u64) -> u64 {
    if c >= 64 {
        return xt_fail(98);
    }
    xt_bn[1] = 0;
    xt_call(to, value);
    if two == 1 {
        xt_call(to, value);
    }
    let o = xt_tx();
    let n = xt_bn[0];
    let tk = bufaddr(xt_tok);
    if hot == 1 {
        store8(tk + 19, 1);
    }
    xt_rec(0, o, n, tk);
    let r = bufaddr(xt_recs);
    store8(tk + 19, 5);
    xt_admit(1);
    let ref = xt_out_ref(0);
    xt_ref[c] = ref;
    // the expected footprint: imp_fp_call's on the same call by the same
    // sender, as the reference has it
    let e = XR_FP_NONE;
    if two == 0 && value == 0 && hot == 0 {
        e = xt_lookup(to, r + XR_SENDER, bufaddr(xt_in), xt_inl, bufaddr(xt_exp));
        if e == XAD_NONE || e > XFP_EMAX {
            e = XR_FP_NONE;
        }
    }
    xt_case_n[c] = e;
    let d = xe_adm_rec(ref);
    let s = xe_adm_fp(ref);
    if hot == 1 {
        if (xr_flags(d) & XR_F_HOT) == 0 || s != XR_FP_NONE || xr_fp_slot(d) != 0 {
            return xt_fail(10);
        }
        return 0;
    }
    if (xr_flags(d) & XR_F_HOT) != 0 || xr_fp_slot(d) != s {
        return xt_fail(11);
    }
    if e == XR_FP_NONE {
        if s != XR_FP_NONE {
            return xt_fail(12);
        }
        return 0;
    }
    if s >= XFP_NS || e == 0 {
        return xt_fail(13);
    }
    let reg = xm_at(XM_R_FP, XFP_REGB);
    if load64(reg + 8 * s) != e {
        return xt_fail(14);
    }
    let base = reg + XFP_CW + XFP_SLB * s;
    let w = 0;
    while w < 16 * e && w < 128 fuel 128 {
        if load64(base + 8 * w) != load64(bufaddr(xt_exp) + 8 * w) {
            return xt_fail(15);
        }
        w = w + 1;
    }
    return 0;
}

// The leader: case c's record interned; its kids hold its entries' keys.
@total fn xt_lead(o: XsOwn, c: u64) -> u64 {
    if c >= 64 {
        return xt_fail(99);
    }
    let ref = xt_ref[c];
    let e = xt_case_n[c];
    let j = xfp_rec_n();
    let got = xfp_intern(o, xe_adm_rec(ref));
    if e == XR_FP_NONE {
        if got != 0 || xfp_rec_n() != j {
            return xt_fail(20);
        }
        return 0;
    }
    if got != e || xfp_rec_n() != j + 1 || xfp_rec_count(j) != e {
        return xt_fail(21);
    }
    let s = xe_adm_fp(ref);
    let reg = xm_at(XM_R_FP, XFP_REGB);
    let base = reg + XFP_CW + XFP_SLB * (s & XFP_NSM);
    let f0 = xfp_rec_first(j);
    let i = 0;
    while i < e && i < XFP_EMAX fuel 8 {
        let kw = xfp_kid_at(f0 + i);
        let kid = kw & 4294967295;
        let en = base + 128 * i;
        if kid == 0 || xk_kind(kid) != XsKind.Slot || (kw >> 32) != (load64(en + 56) & 255) {
            return xt_fail(22);
        }
        let ka = xk_addr(kid);
        let ks = xk_slot(kid);
        let b = 0;
        while b < 20 fuel 20 {
            if load8(ka + b) != load8(en + 32 + b) {
                return xt_fail(23);
            }
            b = b + 1;
        }
        b = 0;
        while b < 32 fuel 32 {
            if load8(ks + b) != load8(en + b) {
                return xt_fail(24);
            }
            b = b + 1;
        }
        i = i + 1;
    }
    return 0;
}

// ---- the kids' lifecycle (xe_fp.tl xfp_keep, xfp_fin) ----

// The block's distinct kids into d (at most 48): their count.
@span(d, 384) fn xt_distinct(d: u64) -> u64 {
    let n = xfp_rec_first(xfp_rec_n());
    let m = 0;
    let i = 0;
    while i < n && i < 48 fuel 48 {
        let kid = xfp_kid_at(i) & 4294967295;
        let j = 0;
        let seen = 0;
        while j < m && j < 48 fuel 48 {
            if load64(d + 8 * j) == kid {
                seen = 1;
            }
            j = j + 1;
        }
        if seen == 0 && m < 48 {
            store64(d + 8 * m, kid);
            m = m + 1;
        }
        i = i + 1;
    }
    return m;
}

// 1 when kid is one of d's m.
@span(d, 384) fn xt_has(d: u64, m: u64, kid: u64) -> u64 {
    let j = 0;
    while j < m && j < 48 fuel 48 {
        if load64(d + 8 * j) == kid {
            return 1;
        }
        j = j + 1;
    }
    return 0;
}

// Part 4, on part 2's block (number 5, k0 the keys interned before it, a
// fresh table): sealed, its kids freed once each; finalized up to 4,
// nothing comes back; the next block interns case 1's keys again (revived:
// the same kids, no new key); finalized up to 5, only the kids not revived
// come back (out of the index); the next block sealed (6) and finalized,
// its kids come back; a block never sealed has its kids freed by the next
// xfp_begin with the last number (6) and reclaimed at 6.
fn xt_life(o: XsOwn, k0: u64) -> u64 {
    let d1 = xt_distinct(bufaddr(xt_k1));
    let r0 = xk_stat(1);
    if d1 == 0 || d1 != wsub(xk_stat(0), k0) || xfp_keep(o, 5) != d1 {
        return xt_fail(40);
    }
    let i = 0;
    while i < d1 && i < 48 fuel 48 {
        if xk_freed(load64(bufaddr(xt_k1) + 8 * i)) != 5 {
            return xt_fail(41);
        }
        i = i + 1;
    }
    if xfp_fin(o, 4) != 0 || xs_committed() != 4 || xk_stat(1) != r0 {
        return xt_fail(42);
    }
    xfp_begin();
    let v0 = xk_stat(2);
    let k1 = xk_stat(0);
    xfp_intern(o, xe_adm_rec(xt_ref[1]));
    let dv = xt_distinct(bufaddr(xt_k2));
    if dv == 0 || dv >= d1 {
        return xt_fail(43);
    }
    i = 0;
    while i < dv && i < 48 fuel 48 {
        if xt_has(bufaddr(xt_k1), d1, load64(bufaddr(xt_k2) + 8 * i)) == 0 || xk_freed(load64(bufaddr(xt_k2) + 8 * i)) != 0 {
            return xt_fail(44);
        }
        i = i + 1;
    }
    if wsub(xk_stat(2), v0) != dv || xk_stat(0) != k1 {
        return xt_fail(45);
    }
    if xfp_fin(o, 5) != wsub(d1, dv) || wsub(xk_stat(1), r0) != wsub(d1, dv) || xs_committed() != 5 {
        return xt_fail(46);
    }
    i = 0;
    while i < d1 && i < 48 fuel 48 {
        let kid = load64(bufaddr(xt_k1) + 8 * i);
        let f = xk_find(o, xk_addr(kid), xk_slot(kid), XsKind.Slot);
        if xt_has(bufaddr(xt_k2), dv, kid) == 1 {
            if f != kid || xk_freed(kid) != 0 {
                return xt_fail(47);
            }
        } else if f != 0 {
            return xt_fail(47);
        }
        i = i + 1;
    }
    if xfp_keep(o, 6) != dv || xfp_fin(o, 6) != dv || xs_committed() != 6 {
        return xt_fail(48);
    }
    // never sealed
    xfp_begin();
    xfp_intern(o, xe_adm_rec(xt_ref[2]));
    let d3 = xt_distinct(bufaddr(xt_k2));
    xfp_begin();
    if d3 == 0 || xfp_rec_n() != 0 {
        return xt_fail(49);
    }
    i = 0;
    while i < d3 && i < 48 fuel 48 {
        if xk_freed(load64(bufaddr(xt_k2) + 8 * i)) != 6 {
            return xt_fail(49);
        }
        i = i + 1;
    }
    // the watermark never goes back; at 6 again the block's kids come back
    if xfp_fin(o, 3) != d3 || xs_committed() != 6 {
        return xt_fail(50);
    }
    return 0;
}

// Synthetic footprints in slot s (region XM_R_FP): record xt_frec with
// XR_FP_SLOT s and 8 entries, slots (c, 0..7) of account 0x33.., written
// and exact; interned. The kids interned.
fn xt_synth(o: XsOwn, s: u64, c: u64) -> u64 {
    let reg = xm_at(XM_R_FP, XFP_REGB);
    let s1 = s & XFP_NSM;
    store64(reg + 8 * s1, 8);
    let e = reg + XFP_CW + XFP_SLB * s1;
    let i = 0;
    while i < 8 fuel 8 {
        let en = e + 128 * i;
        let w = 0;
        while w < 16 fuel 16 {
            store64(en + 8 * w, 0);
            w = w + 1;
        }
        store64(en, c);
        store64(en + 8, i);
        let b = 0;
        while b < 20 fuel 20 {
            store8(en + 32 + b, 0x33);
            b = b + 1;
        }
        store64(en + 56, 11);
        i = i + 1;
    }
    let r = bufaddr(xt_frec);
    xr_set_colf(r, 0, 0, 0);
    xr_set_fp_slot(r, s1);
    return xfp_intern(o, r);
}

// Part 5: the table full. One block of synthetic footprints (8 new keys
// each) until an intern stops short: the block's keys and its full count
// are xfp_intern's, as before the lifecycle; sealed (7) and finalized,
// every kid comes back, and blocks of 4,096 new keys intern whole again,
// a steady-state one (sealed and finalized too) with no page fault.
fn xt_full(o: XsOwn) -> u64 {
    xfp_begin();
    let k0 = xk_stat(0);
    let tot = 0;
    let got = 8;
    let c = 1;
    while got == 8 && c < 9000 fuel 9000 {
        got = xt_synth(o, 0, c);
        tot = wadd(tot, got);
        c = c + 1;
    }
    if got >= 8 || xfp_rec_n() != wsub(c, 1) || wsub(xk_stat(0), k0) != tot || xfp_kid_at(wsub(tot, 1)) == 0 {
        return xt_fail(60);
    }
    if xfp_rec_first(xfp_rec_n()) != tot {
        return xt_fail(61);
    }
    let r0 = xk_stat(1);
    if xfp_keep(o, 7) != tot || xfp_fin(o, 7) != tot || wsub(xk_stat(1), r0) != tot {
        return xt_fail(62);
    }
    // room again: a warm block, then one metered
    let blk = 0;
    let d = 1;
    while blk < 2 fuel 2 {
        if blk == 1 {
            xm_fault_begin();
        }
        xfp_begin();
        let j = 0;
        let n = 0;
        while j < 512 fuel 512 {
            n = wadd(n, xt_synth(o, 0, wadd(c, j)));
            j = j + 1;
        }
        c = wadd(c, 512);
        if n != 4096 || xfp_keep(o, wadd(8, blk)) != 4096 || xfp_fin(o, wadd(8, blk)) != 4096 {
            return xt_fail(63);
        }
        if blk == 1 {
            d = xm_fault_end();
        }
        blk = blk + 1;
    }
    if d != 0 {
        put_num(d);
        put(10);
        return xt_fail(64);
    }
    return 0;
}

fn main() -> u64 {
    read_all();
    if len == 0 && argc() > 1 {
        return xt_fail(35);                  // asked to check, but no reference on stdin
    }
    if len == 0 {
        xt_q = 1;
    } else {
        xt_load();
    }
    xt_vary = 1;
    if xm_plan(XM_R_RECS, XAD_PMIN * XAD_SLOTB, 2097152) != 0 || xm_plan(XM_R_FP, XFP_REGB, 2097152) != 0 || xs_plan(65536, 1024) != 0 {
        return xt_fail(1);
    }
    if xm_open(XO_POP) != 0 || xs_open(65536, 1024) != 0 {
        return xt_fail(2);
    }
    if xe_adm_init(xm_at(XM_R_RECS, XAD_PMIN * XAD_SLOTB), XAD_PMIN * XAD_SLOTB, XAD_PMIN) != 0 {
        return xt_fail(3);
    }
    if xe_adm_fp_init() != 0 || xe_adm_fpcount(3) != XFP_NS {
        return xt_fail(3);
    }
    xe_adm_head(XT_NOW, 1, 0);
    let i = 0;
    while i < 20 fuel 20 {
        xt_snd[i] = 0x11;
        xt_tok[i] = 0;
        xt_oth[i] = 0x22;
        i = i + 1;
    }
    xt_tok[0] = 0x20;
    xt_tok[1] = 0xc0;
    xt_tok[19] = 5;                          // a TIP-20 (0x20c0, 10 zero bytes, ..05)
    let tk = bufaddr(xt_tok);
    let ot = bufaddr(xt_oth);
    let sn = bufaddr(xt_snd);
    // 1. the cases
    xt_sel(0xa9059cbb); xt_waddr(ot); xt_wnum(1000);
    xt_case(0, tk, 0, 0, 0);                 // transfer
    xt_sel(0x95777d59); xt_waddr(ot); xt_wnum(1000); xt_wnum(77);
    xt_case(1, tk, 0, 0, 0);                 // transferWithMemo
    xt_sel(0x23b872dd); xt_waddr(sn); xt_waddr(ot); xt_wnum(5);
    xt_case(2, tk, 0, 0, 0);                 // transferFrom
    xt_sel(0x40c10f19); xt_waddr(ot); xt_wnum(5);
    xt_case(3, tk, 0, 0, 0);                 // mint
    xt_sel(0x42966c68); xt_wnum(5);
    xt_case(4, tk, 0, 0, 0);                 // burn
    xt_sel(0x095ea7b3); xt_waddr(ot); xt_wnum(5);
    xt_case(5, tk, 0, 0, 0);                 // approve
    xt_sel(0xa9059cbb); xt_waddr(ot); xt_wnum(1000);
    xt_case(6, ot, 0, 0, 0);                 // a transfer's input to a non-TIP-20
    xt_case(7, tk, 0, 1, 0);                 // two calls
    xt_case(8, tk, 3, 0, 0);                 // a value
    xt_case(9, tk, 0, 0, 1);                 // the hot kind
    xt_sel(0xdeadbeef); xt_waddr(ot); xt_wnum(5);
    xt_case(10, tk, 0, 0, 0);                // no spec-defined op
    xt_sel(0xa9059cbb);
    xt_case(11, tk, 0, 0, 0);                // a short input
    xt_vary = 0;
    if xt_q == 1 {
        // and part 3's call (one sender)
        xt_sel(0x40c10f19); xt_waddr(ot); xt_wnum(9);
        xt_rec(0, 0, 0, tk);
        xt_lookup(tk, bufaddr(xt_recs) + XR_SENDER, bufaddr(xt_in), xt_inl, bufaddr(xt_exp));
        return xt_print_q();
    }
    let c = 0;
    let nfp = 0;
    while c < 12 fuel 12 {
        if xt_case_n[c] != XR_FP_NONE {
            nfp = wadd(nfp, 1);
        }
        c = c + 1;
    }
    if nfp != 6 || xe_adm_fpcount(0) != 6 || xe_adm_fpcount(1) != 5 || xe_adm_fpcount(2) != 0 {
        return xt_fail(4);
    }
    // 2. the leader
    if xfp_on() != 1 {
        return xt_fail(5);
    }
    let o = xs_own(1);
    xfp_begin();
    let k0 = xk_stat(0);
    c = 0;
    while c < 12 fuel 12 {
        xt_lead(o, c);
        c = c + 1;
    }
    if xfp_rec_n() != 6 {
        return xt_fail(6);
    }
    // 4. the kids' lifecycle
    xt_life(o, k0);
    // 3. slot accounting: fill every slot, then one more
    let left = xe_adm_fpcount(3);
    if left > XFP_NS {
        return xt_fail(16);
    }
    xt_sel(0x40c10f19); xt_waddr(ot); xt_wnum(9);
    let made = 0;
    let first = XFP_NS;
    let want = wadd(left, 1);
    let nb = 0;
    while nb < 70 && made < want fuel 70 {
        nb = nb + 1;
        let m = XT_B;
        if m > want - made {
            m = want - made;
        }
        xt_rawp = 0;
        let q = 0;
        while q < m && q < XT_B fuel 256 {
            xt_bn[1] = 0;
            xt_call(tk, 0);
            let ro = xt_tx();
            xt_rec(q, ro, xt_bn[0], tk);
            q = q + 1;
        }
        xt_admit(m);
        if first == XFP_NS {
            first = xt_out_ref(0);
        }
        made = wadd(made, m);
    }
    let last = xt_out_ref(wsub(made, 1) % XT_B);
    if xe_adm_fp(last) != XR_FP_NONE || xe_adm_fpcount(2) != 1 || xe_adm_fpcount(3) != 0 {
        return xt_fail(7);
    }
    // a finalized ref and a dropped one give their slots back
    let fs = xe_adm_fp(xt_ref[0]);
    xad_st32(bufaddr(xt_out), XT_B, 0, xt_ref[0]);
    if xe_adm_fin(bufaddr(xt_out), 1) != 1 || xe_adm_drop(first) != 0 || xe_adm_fpcount(3) != 2 {
        return xt_fail(8);
    }
    // the next two take them (the last one freed on top)
    xt_rawp = 0;
    xt_bn[1] = 0;
    xt_call(tk, 0);
    let r0 = xt_tx();
    xt_rec(0, r0, xt_bn[0], tk);
    xt_bn[1] = 0;
    xt_call(tk, 0);
    let r1 = xt_tx();
    xt_rec(1, r1, xt_bn[0], tk);
    xt_admit(2);
    let a = xe_adm_fp(xt_out_ref(0));
    let b = xe_adm_fp(xt_out_ref(1));
    if a == XR_FP_NONE || b == XR_FP_NONE || a == b || (a != fs && b != fs) || xe_adm_fpcount(3) != 0 {
        return xt_fail(9);
    }
    // 5. the table full
    xt_full(o);
    put('x'); put('e'); put('_'); put('f'); put('p'); put(' '); put('o'); put('k');
    put(' '); put('f'); put('p'); put('='); put_num(xe_adm_fpcount(0));
    put(' '); put('n'); put('o'); put('n'); put('e'); put('='); put_num(xe_adm_fpcount(1));
    put(' '); put('f'); put('u'); put('l'); put('l'); put('='); put_num(xe_adm_fpcount(2));
    put(' '); put('k'); put('e'); put('y'); put('s'); put('='); put_num(wsub(xk_stat(0), k0));
    put(' '); put('r'); put('e'); put('c'); put('s'); put('='); put_num(xfp_rec_n());
    xfp_result();
    put(10);
    flush();
    return 0;
}
@halts("a test or tool: bad input or a failed check stops it");
