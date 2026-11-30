// xe_adm_test.tl: property test of xe's admission (src-tl/xe/xe_adm.tl)
// against a reference model written here, tests/xe/run.sh.
//
//   xe_adm_test SEED N FULL [CAP]
//
// CAP: the pool's slots (xe_adm_init's cap, XAD_PMIN0 .. XAT_CAPMAX;
// default XAT_CAPMAX, any value, not only a power of two).
// One process plays the producer (batches of XR records and their raw
// bytes), admission (xe_adm_batch) and the leader (xe_adm_pop,
// xe_adm_requeue, xe_adm_fin, xe_adm_head). N random transactions from
// 16 senders (sender 15 has code) go in random batches: fresh ones,
// duplicates of pending and of finalized ones (pairs of replay hashes share
// their first 8 bytes), early, expired, outside the 300 s window, gas
// below the intrinsic gas or over the cap, fee below the base fee, not the
// hot shape, raw bytes over a slot or outside the batch's, pathUSD transfers large enough to
// exhaust balances, and transfers of AlphaUSD, of a policy token and of four more tokens (only two of
// which get the kernel's token columns 2 and 3, first come: xe_adm_tcol is the seam's column). The model (pending set, per-sender debits, committed
// balances and seen values) predicts every verdict, the order refs come
// out of the ready queue (requeued ones first), each pooled record's
// fields and raw bytes, the pool's count and every sender's pending debit
// after each round; at the end everything is finalized and both tables
// must be empty with every cell reachable. FULL 1 also fills the pool to
// CAP (refusal 10) and drains it; FULL 2 runs the tables with lowered
// probe and shift caps (xat_caps); FULL 3 sends from N new senders with no
// pathUSD, then from a funded new one, over an index of 1,024 accounts
// (xat_fresh). 128-bit fee arithmetic is checked
// against its defining inequality first. Prints
//   xe_adm seed= n= admitted= refused= popped= requeued= fin= codes= bad= ok=
// (codes: the refusals by code, 1..13)
// and exits 1 unless ok.

const XAT_S = 16;
const XAT_SSLOW = 13;         // sender 13 has no account index (XAI_SLOW: as if in xe_aix's stash)
const XAT_RNONE = 31;         // recipient 0x30 31 has none (XR_NOIDX: as if the index were full)
const XAT_RM = 1048575;       // rids (replay ids) below 2^20
const XAT_D = 1000000000000;
const XAT_B = 256;            // records per batch (XAD_BMAX)
const XAT_CAPMAX = 262144;    // the pool's slots at most (the model's arrays)
const XAT_MEMB = XAT_CAPMAX * XAD_SLOTB;
const XAT_RAWN = 200000;      // the batch's raw bytes

var xat_x: u64;
var xat_seen: [u64; 1048576]; // committed seen[rid]
var xat_pend: [u64; 1048576]; // 1 + position in xat_pl while pending
var xat_need: [u64; 1048576];
var xat_snd: [u64; 1048576];
var xat_vb: [u64; 1048576];
var xat_pl: [u64; 262144];    // the pending rids (swap-remove)
@range(262144) var xat_np: u64;
var xat_bal: [u64; 16];       // committed pathUSD balances
var xat_deb: [u64; 16];       // pending debits
var xat_done: [u64; 1024];    // recently finalized rids
var xat_nd: u64;
var xat_q: [u64; 262144];     // admitted rids in order (FIFO)
var xat_qh: u64;
var xat_qt: u64;
var xat_rq: [u64; 262144];    // requeued rids (FIFO, ahead of xat_q)
var xat_rh: u64;
var xat_rt: u64;
var xat_fr: [u64; 262144];    // in flight (popped): refs
var xat_fd: [u64; 262144];    // and rids
@range(262144) var xat_nf: u64;
var xat_exp: [u64; 1024];     // expected codes by batch position
var xat_buf: [u8; 1048576];   // refs for pop / fin (u32 each)
var xat_out: [u8; 1200];      // xe_adm_batch's refs (u32 each)
var xat_recs: [u8; 76800];    // a batch's records (XAT_B)
var xat_raw: [u8; 200000];    // their raw bytes
var xat_rc: u64;              // the raw bytes' cursor
var xat_mem: [u8; XAT_MEMB];  // the pool's memory (CAP * XAD_SLOTB of it)
var xat_now: u64;
var xat_base: u64;
var xat_cap: u64;
var xat_hok: u64;
var xat_rid: u64;             // the next fresh rid
var xat_bad: u64;
var xat_adm: u64;
var xat_ref: u64;
var xat_pop: u64;
var xat_req: u64;
var xat_fin: u64;
var xat_full: u64;
var xat_codes: [u64; 16];
var xat_a: [u8; 32];          // an address
var xat_tcol: [u64; 8];       // the model's token columns by token (last byte 0..6), + 1 (0: none)
var xat_ntk: u64;             // columns taken (pathUSD and AlphaUSD from the start)
var xat_nrun: u64;            // admission's probe-run refusals the model took back (xat_unadmit)
var xat_nocol: u64;
var xat_noix: u64;            // pooled transactions with no account index (the general tier)           // pooled transactions of a hot token past the columns (general tier)

@total fn xat_rnd() -> u64 {
    let x = xat_x;
    x = x ^ (x >> 12);
    x = x ^ (x << 25);
    x = x ^ (x >> 27);
    xat_x = x;
    return wmul(x, 0x2545F4914F6CDD1D);
}

@total fn xat_mix(i: u64) -> u64 {
    let z = wmul(wadd(i, 0x9E3779B97F4A7C15), 0xBF58476D1CE4E5B9);
    z = wmul(z ^ (z >> 31), 0x94D049BB133111EB);
    return z ^ (z >> 29);
}

@total fn xat_num(i: u64, def: u64) -> u64 {
    if argc() <= i {
        return def;
    }
    let n = sys_argv_raw(i);
    let v = 0;
    let k = 0;
    while k < n && k < 20 fuel 20 {
        let c = sys_arg[k];
        if c >= '0' && c <= '9' && v < 100000000000 {
            v = v * 10 + (c - '0');
        }
        k = k + 1;
    }
    return v;
}

@total fn xat_fail(what: u64) -> u64 {
    xat_bad = wadd(xat_bad, 1);
    if xat_bad <= 10 {
        put('B'); put('A'); put('D'); put(' ');
        put_num(what);
        put(10);
    }
    return 0;
}

// ---- the seams ----

@span(slot, 32) fn xe_adm_seen(slot: u64) -> u64 {
    return xat_seen[load64(slot + 8) & XAT_RM];
}

@span(a, 20, out, 16) fn xe_adm_bal(a: u64, idx: u64, out: u64) -> u64 {
    if load8(a) == 0x40 {
        // xat_fresh's new senders: no pathUSD, or (last byte 1) plenty
        store64(out, 0);
        store64(out + 8, 0);
        if load8(a + 19) == 1 {
            store64(out, 100000000000000);
        }
        return 0;
    }
    let s = load8(a + 1) & 15;
    if s == 15 {
        return XadRej.Acct;
    }
    store64(out, xat_bal[s]);
    store64(out + 8, 0);
    return 0;
}

// Sender XAT_SSLOW answers XAI_SLOW and recipient XAT_RNONE XR_NOIDX:
// their transactions are admitted as the general tier (no hot bit or kind,
// no columns, XR_NOIDX), with the sender's debits keyed by address.
@span(a, 20) fn xe_adm_idx(a: u64) -> u64 {
    if load8(a) == 0x10 && load8(a + 1) == XAT_SSLOW && load8(a + 19) == 0 {
        return XAI_SLOW;
    }
    if load8(a) == 0x30 && load8(a + 1) == XAT_RNONE && load8(a + 19) == 0 {
        return XR_NOIDX;
    }
    return xai_insert(a);
}

@span(a, 20) fn xe_adm_col(a: u64) -> u64 {
    return xe_adm_tcol(a);
}

// Token 0x20c0..02 has a transfer policy: the general tier.
@span(a, 20) fn xe_adm_hot(a: u64) -> u64 {
    return load8(a + 19) != 2;
}

// No footprints here (xe_adm_fp_init is not called: every general record
// keeps XR_FP_NONE).
@span(c20, 20, snd, 20, inp, n, out, 6144) fn xe_adm_fpc(c20: u64, snd: u64, inp: u64, n: u64, out: u64) -> u64 {
    return XAD_NONE;
}

// ---- 128-bit fee arithmetic ----

// 1 when hi:lo >= bh:bl.
@total fn xat_ge(hi: u64, lo: u64, bh: u64, bl: u64) -> u64 {
    return hi > bh || (hi == bh && lo >= bl);
}

// ceil(g * m / 10^12) = Q: Q * 10^12 >= g * m > (Q - 1) * 10^12.
@total fn xat_fee_ok(g: u64, m: u64) -> u64 {
    let pl = xad_mul(g, m);
    let ph = xad_hi;
    let ql = xad_fee(g, m);
    let qh = xad_hi;
    if qh > 18446744 {
        return 0;
    }
    let tl = xad_mul(ql, XAT_D);
    let th = wadd(xad_hi, qh * XAT_D);
    if xat_ge(th, tl, ph, pl) == 0 {
        return 0;
    }
    // (Q - 1) * 10^12 = Q * 10^12 - 10^12 < g * m
    let ul = wsub(tl, XAT_D);
    let uh = th;
    if tl < XAT_D {
        uh = wsub(th, 1);
    }
    if ql == 0 && qh == 0 {
        return g == 0 || m == 0;
    }
    return xat_ge(uh, ul, ph, pl) == 0;
}

// ---- transactions ----

// The address of sender s (or recipient 0x30 r, token t) into xat_a.
@total fn xat_addr(b0: u64, b1: u64, last: u64) -> u64 {
    let a = bufaddr(xat_a);
    store64(a, b0 | (b1 << 8));
    store64(a + 8, 0);
    store64(a + 16, 0);
    store64(a + 24, 0);
    store8(a + 19, last & 255);
    return 0;
}

// The model's verdict (0: admitted) for a transaction, applied to the
// model when admitted.
fn xat_expect(rid: u64, s: u64, shape: u64, va: u64, vb: u64, gl: u64, ig: u64, mf: u64, extra: u64) -> u64 {
    let r = rid & XAT_RM;
    if shape == 0 {
        return XadRej.Shape;
    }
    if xat_pend[r] != 0 {
        return XadRej.Dup;
    }
    if xat_hok == 0 {
        return XadRej.Head;
    }
    let now = xat_now;
    if va != 0 && now < va {
        return XadRej.Early;
    }
    if vb <= now {
        return XadRej.Expired;
    }
    if vb - now > 300 {
        return XadRej.Window;
    }
    if gl < ig || (xat_cap != 0 && gl > xat_cap) {
        return XadRej.Gas;
    }
    if mf < xat_base {
        return XadRej.Fee;
    }
    if xat_seen[r] > now {
        return XadRej.Seen;
    }
    if gl > 1000000 || mf > 1000000000000 || extra > 1000000000000 {
        return 99;                  // the model's arithmetic stays in 64 bits
    }
    let need = (gl * mf + XAT_D - 1) / XAT_D + extra;
    let si = s & 15;
    if si == 15 {
        return XadRej.Acct;
    }
    if xat_bal[si] < wadd(xat_deb[si], need) {
        return XadRej.Bal;
    }
    if xat_np >= xe_adm_cap() || xat_np >= 262144 {
        return XadRej.Full;
    }
    xat_deb[si] = wadd(xat_deb[si], need);
    xat_need[r] = need;
    xat_snd[r] = si;
    xat_vb[r] = vb;
    xat_pl[xat_np] = r;
    xat_np = xat_np + 1;
    xat_pend[r] = xat_np;
    xat_q[xat_qt & 262143] = r;
    xat_qt = wadd(xat_qt, 1);
    return 0;
}

// The model: rid r leaves the pool (finalized); committed when commit is 1.
fn xat_mfin(r0: u64, commit: u64) -> u64 {
    let r = r0 & XAT_RM;
    let p = xat_pend[r];
    if p == 0 || p > xat_np || p > 262144 {
        return xat_fail(1);
    }
    let s = xat_snd[r] & 15;
    xat_deb[s] = wsub(xat_deb[s], xat_need[r]);
    // swap-remove from the pending list
    let last = xat_pl[(xat_np - 1) & 262143] & XAT_RM;
    xat_pl[(p - 1) & 262143] = last;
    xat_pend[last] = p;
    xat_np = xat_np - 1;
    xat_pend[r] = 0;
    if commit == 1 {
        xat_seen[r] = xat_vb[r];
        xat_bal[s] = wsub(xat_bal[s], xat_need[r]);
    }
    xat_done[xat_nd & 1023] = r;
    xat_nd = wadd(xat_nd, 1);
    return 0;
}

// One transaction into the producer's ring at position pos (room was
// reserved): its expected code kept by position. kind: xat_gen's choice.
fn xat_put(pos: u64, kind: u64) -> u64 {
    let now = xat_now;
    let rid = xat_rid;
    let fresh = 1;
    if kind >= 50 && kind < 57 && xat_np != 0 {
        rid = xat_pl[xat_rnd() % xat_np & 262143];            // pending
        fresh = 0;
    } else if kind >= 57 && kind < 62 && xat_nd != 0 {
        let k = xat_rnd() % 1024;
        if k < xat_nd {
            rid = xat_done[k];                                 // finalized
            fresh = 0;
        }
    }
    if fresh == 1 {
        xat_rid = wadd(xat_rid, 1);
    }
    let s = xat_rnd() % 15;
    if kind >= 87 && kind < 90 {
        s = 15;
    }
    let va = 0;
    if xat_rnd() % 4 == 0 && now > 10 {
        va = wsub(now, xat_rnd() % 10);
    }
    let vb = wadd(now, 1 + xat_rnd() % 300);
    let gl = 21000 + xat_rnd() % 80000;
    let ig = 21000 + xat_rnd() % 1000;
    if ig > gl {
        ig = gl;
    }
    let mf = wadd(xat_base, xat_rnd() % 100000000000);
    let tok = 1;
    let amt = xat_rnd() % 5000;
    let len = 40 + xat_rnd() % 260;
    let shape = 1;
    let outside = 0;
    let fl = XR_F_HOT | XR_F_SENDER;
    if kind >= 62 && kind < 66 {
        va = wadd(now, 1 + xat_rnd() % 20);
    } else if kind >= 66 && kind < 70 {
        vb = wsub(now, xat_rnd() % 5);
    } else if kind >= 70 && kind < 74 {
        vb = wadd(now, 301 + xat_rnd() % 100);
    } else if kind >= 74 && kind < 78 {
        ig = wadd(gl, 1 + xat_rnd() % 100);
    } else if kind >= 78 && kind < 80 && xat_cap != 0 {
        gl = wadd(xat_cap, 1);
        ig = 21000;
    } else if kind >= 80 && kind < 84 && xat_base != 0 {
        mf = xat_rnd() % xat_base;
    } else if kind >= 84 && kind < 87 {
        shape = 0;
        let v = xat_rnd() % 3;
        if v == 0 {
            fl = XR_F_HOT;
        } else if v == 1 {
            len = XAD_RAWC + 1 + xat_rnd() % 100;
        } else {
            outside = 1;
        }
    } else if kind >= 90 {
        tok = 0;
        amt = xat_rnd() % 30000000;
    }
    if xat_rnd() % 3 == 0 {
        tok = 0;
    } else if tok == 1 && xat_rnd() % 8 == 0 {
        tok = 2;                    // a policy token: admitted, general tier
    } else if tok == 1 && xat_rnd() % 6 == 0 {
        tok = 3 + xat_rnd() % 4;    // four more tokens: two get columns, first come
    }
    let extra = 0;
    if tok == 0 {
        extra = amt;
    }
    let rx = xat_rnd() % 32;
    let code = xat_expect(rid, s, shape, va, vb, gl, ig, mf, extra);
    xat_exp[pos & 1023] = code;
    let noix = s == XAT_SSLOW || rx == XAT_RNONE;
    if code == 0 && noix == 0 && tok != 2 && tok < 8 && xat_tcol[tok] == 0 && xat_ntk < 4 {
        xat_ntk = xat_ntk + 1;
        xat_tcol[tok] = xat_ntk;     // its column + 1, on its first admission
    }
    let off = xat_rc;
    if outside == 1 {
        off = XAT_RAWN - xat_rnd() % 20;
    } else if off > XAT_RAWN || len > XAT_RAWN - off {
        return xat_fail(2);
    } else {
        let raw = bufaddr(xat_raw);
        let i = 0;
        while i < len && i < 1024 fuel 1024 {
            let o2 = wadd(off, i);
            if o2 < XAT_RAWN {
                store8(raw + o2, wadd(wmul(rid, 7), i) & 255);
            }
            i = i + 1;
        }
        xat_rc = off + len;
    }
    if pos >= XAT_B {
        return xat_fail(17);
    }
    let r = bufaddr(xat_recs) + XR_SZ * pos;
    xr_set_idx(r, XR_NOIDX, XR_NOIDX);
    xr_set_colf(r, XR_NOCOL, XR_NOCOL, fl);
    store64(r + XR_GAS, gl);
    store64(r + XR_VB, vb);
    store64(r + XR_MAXFEE, mf);
    store64(r + XR_PRIO, 0);
    store64(r + XR_AMT, amt);
    store64(r + XR_AMT + 8, 0);
    store64(r + XR_POS, pos);
    xr_set_len(r, len, ig);
    store64(r + XR_RAW, off);
    store64(r + XR_VA, va);
    store64(r + XR_HASH, xat_mix(rid ^ 77));
    store64(r + XR_REPLAY, xat_mix(rid >> 1));
    store64(r + XR_REPLAY + 8, rid);
    store64(r + XR_REPLAY + 16, xat_mix(rid ^ 3));
    store64(r + XR_REPLAY + 24, xat_mix(rid ^ 5));
    store64(r + XR_SEEN, xat_mix(rid ^ 9));
    store64(r + XR_SEEN + 8, rid);
    store64(r + XR_SEEN + 16, 0);
    store64(r + XR_SEEN + 24, 0);
    // sender 0x10 s, recipient 0x30 x, token 0x20c0..00 (pathUSD) or ..01
    store64(r + XR_SENDER, 0x10 | (s << 8));
    store64(r + XR_SENDER + 8, 0);
    store64(r + XR_SENDER + 12, 0);
    store64(r + XR_TO, 0x30 | (rx << 8));
    store64(r + XR_TO + 8, 0);
    store64(r + XR_TO + 12, 0);
    store64(r + XR_TOKEN, 0xc020);
    store64(r + XR_TOKEN + 8, 0);
    store64(r + XR_TOKEN + 12, tok << 56);
    return 0;
}

// The leader pops up to k refs and checks them against the model's queue
// (requeued first) and each pooled record.
fn xat_pop(k: u64) -> u64 {
    let buf = bufaddr(xat_buf);
    let m = k;
    if m > 262144 {
        m = 262144;
    }
    let n = xe_adm_pop(buf, m);
    let i = 0;
    while i < n && i < m fuel 262144 {
        let ref = xad_ld32(buf, m, i);
        let d = xe_adm_rec(ref);
        let rid = load64(d + XR_REPLAY + 8) & XAT_RM;
        let want = 0;
        if xat_rh != xat_rt {
            want = xat_rq[xat_rh & 262143];
            xat_rh = wadd(xat_rh, 1);
        } else if xat_qh != xat_qt {
            want = xat_q[xat_qh & 262143];
            xat_qh = wadd(xat_qh, 1);
        } else {
            xat_fail(3);
        }
        if rid != want {
            xat_fail(4);
        }
        // the pooled record: admitted, indexed, its columns and raw bytes
        let s = load64(d + XR_SENDER) >> 8 & 255;
        xat_addr(0x10, s, 0);
        let rx = (load64(d + XR_TO) >> 8) & 255;
        let tk = load64(d + XR_TOKEN + 12) >> 56;
        let wcol = XR_NOCOL;
        let whot = 0;
        let wfee = 0;
        let wsi = xai_find(bufaddr(xat_a));
        let wri = xr_recip_idx(d);
        if s == XAT_SSLOW || rx == XAT_RNONE {
            // no account index: the general tier, no columns, XR_NOIDX
            wfee = XR_NOCOL;
            if s == XAT_SSLOW {
                wsi = XR_NOIDX;
            }
            if rx == XAT_RNONE {
                wri = XR_NOIDX;
            }
            if (xr_flags(d) & 240) != 0 {
                xat_fail(23);               // a hot kind left on
            }
            xat_noix = wadd(xat_noix, 1);
        } else if tk != 2 && tk < 8 && xat_tcol[tk] != 0 {
            wcol = wsub(xat_tcol[tk], 1);
            whot = XR_F_HOT;
        } else if tk != 2 {
            xat_nocol = wadd(xat_nocol, 1);
        }
        if (xr_flags(d) & XR_F_ADMIT) == 0 || (xr_flags(d) & XR_F_HOT) != whot || xr_sender_idx(d) != wsi || xr_recip_idx(d) != wri || xr_fee_col(d) != wfee || xr_token_col(d) != wcol {
            xat_fail(5);
        }
        let len = xr_raw_len(d);
        if load64(d + XR_RAW) != xe_adm_rawb() + XAD_RAWC * ref || ref >= xe_adm_cap() || len > XAD_RAWC {
            xat_fail(6);
        } else {
            let raw = xe_adm_raw(ref);
            let j = 0;
            while j < len && j < XAD_RAWC fuel 512 {
                if load8(raw + j) != (wadd(wmul(rid, 7), j) & 255) {
                    xat_fail(7);
                    break;
                }
                j = j + 1;
            }
        }
        if xat_nf < 262144 {
            xat_fr[xat_nf] = ref;
            xat_fd[xat_nf] = rid;
            xat_nf = xat_nf + 1;
        }
        i = i + 1;
    }
    xat_pop = wadd(xat_pop, n);
    return n;
}

// The leader requeues up to k in-flight refs (the oldest first).
fn xat_requeue(k: u64) -> u64 {
    let n = k;
    if n > xat_nf {
        n = xat_nf;
    }
    let i = 0;
    while i < n && i < 262144 fuel 262144 {
        xe_adm_requeue(xat_fr[i]);
        xat_rq[xat_rt & 262143] = xat_fd[i];
        xat_rt = wadd(xat_rt, 1);
        i = i + 1;
    }
    // drop them from the in-flight list
    let j = 0;
    while j + n < xat_nf && j < 262144 fuel 262144 {
        xat_fr[j] = xat_fr[(j + n) & 262143];
        xat_fd[j] = xat_fd[(j + n) & 262143];
        j = j + 1;
    }
    if n <= xat_nf {
        xat_nf = xat_nf - n;
    }
    xat_req = wadd(xat_req, n);
    return n;
}

// The leader finalizes up to k in-flight refs (the newest first); with
// junk 1 the list also names a free slot and a ref past the pool, which
// xe_adm_fin skips.
fn xat_finalize(k: u64, junk: u64) -> u64 {
    let n = k;
    if n > xat_nf {
        n = xat_nf;
    }
    if n > 200000 {
        n = 200000;
    }
    let buf = bufaddr(xat_buf);
    let i = 0;
    while i < n && xat_nf != 0 && i < 200000 fuel 200000 {
        xat_nf = xat_nf - 1;
        xad_st32(buf, 262144, i, xat_fr[xat_nf]);
        xat_mfin(xat_fd[xat_nf], xat_rnd() % 2);
        i = i + 1;
    }
    let m = i;
    if junk == 1 {
        xad_st32(buf, 262144, m, xe_adm_cap() + 5);
        if m != 0 {
            xad_st32(buf, 262144, m + 1, xad_ld32(buf, 262144, 0));
        } else {
            xad_st32(buf, 262144, m + 1, xe_adm_cap() + 6);
        }
        m = m + 2;
    }
    if xe_adm_fin(buf, m) != i {
        xat_fail(8);
    }
    if i != 0 && xe_adm_drop(xad_ld32(buf, 262144, 0)) != 1 {
        xat_fail(22);               // already freed: not pooled
    }
    xat_fin = wadd(xat_fin, i);
    return i;
}

// A transaction the model admitted that admission refused as full for a
// probe run with no free cell (counted: xe_adm_count(16), each one taken
// back once): out of the model's pending set, debits and admitted FIFO
// (it is among the batch's, the FIFO's last at most XAT_B).
fn xat_unadmit(r0: u64) -> u64 {
    let r = r0 & XAT_RM;
    let p = xat_pend[r];
    if p == 0 || p > xat_np || p > 262144 || xe_adm_count(16) <= xat_nrun {
        return xat_fail(37);
    }
    xat_nrun = wadd(xat_nrun, 1);
    let s = xat_snd[r] & 15;
    xat_deb[s] = wsub(xat_deb[s], xat_need[r]);
    let last = xat_pl[(xat_np - 1) & 262143] & XAT_RM;
    xat_pl[(p - 1) & 262143] = last;
    xat_pend[last] = p;
    xat_np = xat_np - 1;
    xat_pend[r] = 0;
    let i = xat_qt;
    let k = 0;
    let found = 0;
    while k < XAT_B && i != xat_qh fuel 300 {
        i = wsub(i, 1);
        if (xat_q[i & 262143] & XAT_RM) == r {
            found = 1;
            break;
        }
        k = k + 1;
    }
    if found == 0 {
        return xat_fail(38);
    }
    k = 0;
    while wadd(i, 1) != xat_qt && k < XAT_B fuel 300 {
        xat_q[i & 262143] = xat_q[wadd(i, 1) & 262143];
        i = wadd(i, 1);
        k = k + 1;
    }
    xat_qt = wsub(xat_qt, 1);
    return 0;
}

// Admission takes the batch of m records; the producer reads the verdicts,
// and the refs it returned are the admitted records' in order.
fn xat_run(m: u64) -> u64 {
    if m > XAT_B {
        return xat_fail(18);
    }
    let out = bufaddr(xat_out);
    let k = xe_adm_batch(bufaddr(xat_recs), m, bufaddr(xat_raw), XAT_RAWN, out);
    let j = 0;
    let i = 0;
    while i < m && i < XAT_B fuel 300 {
        let r = bufaddr(xat_recs) + XR_SZ * i;
        let f = xr_flags(r);
        let code = (f >> 8) & 255;
        let want = xat_exp[i & 1023];
        if want == 99 {
            xat_fail(9);
        }
        if want == 0 && code == XadRej.Full && (f & XR_F_ADMIT) == 0 && xe_adm_count(16) > xat_nrun {
            xat_unadmit(load64(r + XR_REPLAY + 8));
            want = XadRej.Full;
        }
        if want == 0 {
            if (f & XR_F_ADMIT) == 0 || code != 0 {
                xat_fail(10);
            }
            if j >= k || j >= XAT_B || load64(xe_adm_rec(xad_ld32(out, XAT_B, j)) + XR_REPLAY + 8) != load64(r + XR_REPLAY + 8) {
                xat_fail(19);
            }
            j = wadd(j, 1);
            xat_adm = wadd(xat_adm, 1);
        } else {
            if code != want || (f & XR_F_ADMIT) != 0 {
                xat_fail(1000 + 100 * want + code);
            }
            xat_ref = wadd(xat_ref, 1);
            xat_codes[want & 15] = wadd(xat_codes[want & 15], 1);
        }
        i = i + 1;
    }
    if j != k {
        xat_fail(20);
    }
    return 0;
}

// The pool's count and every sender's pending debit against the model.
fn xat_check() -> u64 {
    if xe_adm_pooled() != xat_np {
        xat_fail(11);
    }
    let s = 0;
    while s < XAT_S fuel 16 {
        xat_addr(0x10, s, 0);
        let got = 0;
        if s == XAT_SSLOW {
            got = xe_adm_debit_a(bufaddr(xat_a));
        } else {
            got = xe_adm_debit(xai_find(bufaddr(xat_a)));
        }
        if got != xat_deb[s] || xad_hi != 0 {
            xat_fail(12);
        }
        s = s + 1;
    }
    return 0;
}

// FULL 2: the probe caps lowered and the homes narrowed (xe_adm_test_cap:
// probes of 4 cells, shifts of 3, 256 pending homes and 4 debit homes), so
// full probe runs (refused XadRej.Full, counted) and tombstones happen. No
// model: each fresh transaction is admitted or refused full; the same batch
// again, each admitted one is a duplicate; after each round's random
// finalizes every live cell lies within the cap of its home with no empty
// cell between (xe_adm_audit) and the pool holds exactly the refs kept; at
// the end both tables are empty and both counts moved.
fn xat_keep(out: u64, k: u64) -> u64 {
    let j = 0;
    while j < k && j < XAT_B fuel 300 {
        if xat_nf >= 262144 {
            return xat_fail(35);
        }
        xat_fr[xat_nf] = xad_ld32(out, XAT_B, j);
        xat_nf = xat_nf + 1;
        j = j + 1;
    }
    return 0;
}

fn xat_cfin(c: u64) -> u64 {
    let buf = bufaddr(xat_buf);
    let i = 0;
    while i < c && xat_nf != 0 && i < 262144 fuel 262144 {
        let p = xat_rnd() % xat_nf;
        xad_st32(buf, 262144, i, xat_fr[p & 262143]);
        xat_fr[p & 262143] = xat_fr[(xat_nf - 1) & 262143];
        xat_nf = xat_nf - 1;
        i = i + 1;
    }
    if xe_adm_fin(buf, i) != i {
        xat_fail(36);
    }
    let np = xe_adm_audit();
    if xad_aud_bad != 0 || np != xat_nf || xe_adm_pooled() != xat_nf || xad_aud_deb > XAT_S {
        xat_fail(34);
    }
    return 0;
}

fn xat_caps(n: u64) -> u64 {
    xe_adm_test_cap(4, 3, 255, 3);
    xat_head();
    let recs = bufaddr(xat_recs);
    let out = bufaddr(xat_out);
    let done = 0;
    let round = 0;
    while done < n && round < 1000000 fuel 1000000 {
        round = round + 1;
        let m = 1 + xat_rnd() % XAT_B;
        if m > n - done {
            m = n - done;
        }
        if m > XAT_B {
            return xat_fail(18);
        }
        xat_rc = 0;
        let i = 0;
        while i < m && i < XAT_B fuel 300 {
            xat_put(i, 0);
            i = i + 1;
        }
        xat_keep(out, xe_adm_batch(recs, m, bufaddr(xat_raw), XAT_RAWN, out));
        i = 0;
        while i < m && i < XAT_B fuel 300 {
            let r = recs + XR_SZ * i;
            let f = xr_flags(r);
            xat_exp[i] = 0;
            if (f & XR_F_ADMIT) == 0 {
                if ((f >> 8) & 255) != XadRej.Full {
                    xat_fail(30);
                }
                xat_exp[i] = XadRej.Full;
            }
            xr_set_colf(r, XR_NOCOL, XR_NOCOL, XR_F_HOT | XR_F_SENDER);
            i = i + 1;
        }
        // the same batch again: admitted ones are duplicates, refused ones admitted or full
        xat_keep(out, xe_adm_batch(recs, m, bufaddr(xat_raw), XAT_RAWN, out));
        i = 0;
        while i < m && i < XAT_B fuel 300 {
            let f = xr_flags(recs + XR_SZ * i);
            let code = (f >> 8) & 255;
            if xat_exp[i] == 0 && code != XadRej.Dup {
                xat_fail(31);
            }
            if xat_exp[i] != 0 && (f & XR_F_ADMIT) == 0 && code != XadRej.Full {
                xat_fail(32);
            }
            i = i + 1;
        }
        done = wadd(done, m);
        xat_cfin(xat_nf / 2 + xat_rnd() % 8);
    }
    xat_cfin(xat_nf);
    if xe_adm_pooled() != 0 || xe_adm_count(16) == 0 || xe_adm_count(17) == 0 {
        xat_fail(33);
    }
    put('x'); put('e'); put('_'); put('a'); put('d'); put('m'); put(' '); put('c'); put('a'); put('p'); put('s');
    put(' '); put('n'); put('='); put_num(n);
    put(' '); put('r'); put('u'); put('n'); put('='); put_num(xe_adm_count(16));
    put(' '); put('t'); put('o'); put('m'); put('b'); put('='); put_num(xe_adm_count(17));
    put(' '); put('o'); put('k'); put('='); put_num(xat_bad == 0);
    put(10);
    flush();
    return xat_bad != 0;
}

// xat_fresh's transaction id at position pos of the batch: a pathUSD
// transfer of 0 from new sender 0x40 id (last byte funded) to new
// recipient 0x50 id, max fee per gas mf.
fn xat_frec(pos: u64, id: u64, mf: u64, funded: u64) -> u64 {
    if pos >= XAT_B {
        return xat_fail(40);
    }
    let rid = wadd(id, 1);
    let r = bufaddr(xat_recs) + XR_SZ * pos;
    xr_set_idx(r, XR_NOIDX, XR_NOIDX);
    xr_set_colf(r, XR_NOCOL, XR_NOCOL, XR_F_HOT | XR_F_SENDER);
    store64(r + XR_GAS, 30000);
    store64(r + XR_VB, wadd(xat_now, 100));
    store64(r + XR_MAXFEE, mf);
    store64(r + XR_PRIO, 0);
    store64(r + XR_AMT, 0);
    store64(r + XR_AMT + 8, 0);
    store64(r + XR_POS, pos);
    xr_set_len(r, 40, 21000);
    store64(r + XR_RAW, 64 * pos);
    store64(r + XR_VA, 0);
    store64(r + XR_HASH, xat_mix(rid ^ 77));
    store64(r + XR_REPLAY, xat_mix(rid ^ 11));
    store64(r + XR_REPLAY + 8, rid);
    store64(r + XR_REPLAY + 16, xat_mix(rid ^ 3));
    store64(r + XR_REPLAY + 24, xat_mix(rid ^ 5));
    store64(r + XR_SEEN, xat_mix(rid ^ 9));
    store64(r + XR_SEEN + 8, rid);
    store64(r + XR_SEEN + 16, 0);
    store64(r + XR_SEEN + 24, 0);
    store64(r + XR_SENDER, 0x40 | (id << 8));
    store64(r + XR_SENDER + 8, 0);
    store64(r + XR_SENDER + 12, funded << 56);
    store64(r + XR_TO, 0x50 | (id << 8));
    store64(r + XR_TO + 8, 0);
    store64(r + XR_TO + 12, 0);
    store64(r + XR_TOKEN, 0xc020);
    store64(r + XR_TOKEN + 8, 0);
    store64(r + XR_TOKEN + 12, 0);
    return 0;
}

// FULL 3: the account index takes only senders that pay. n transfers from
// n new senders with no pathUSD at a base fee above 0 (refused: the
// balance), then n from n more at a base fee of 0 and no max fee (they
// cost nothing: admitted, as the general tier), each to a new recipient:
// the index (1,024 accounts, fewer than n) takes none of them; then a
// funded new sender's two transfers are hot, it and its recipient indexed.
fn xat_fresh(n: u64) -> u64 {
    let recs = bufaddr(xat_recs);
    let out = bufaddr(xat_out);
    let buf = bufaddr(xat_buf);
    let refused = 0;
    let general = 0;
    let ph = 0;
    while ph < 2 fuel 2 {
        let mf = 1000000000;
        xat_base = 1000;
        if ph == 1 {
            mf = 0;
            xat_base = 0;
        }
        xat_head();
        let done = 0;
        let round = 0;
        while done < n && round < 100000 fuel 100000 {
            round = round + 1;
            let m = XAT_B;
            if m > n - done {
                m = n - done;
            }
            if m > XAT_B {
                return xat_fail(48);
            }
            let i = 0;
            while i < m && i < XAT_B fuel 300 {
                xat_frec(i, wadd(wmul(ph, 1000000), wadd(done, i)), mf, 0);
                i = i + 1;
            }
            let got = xe_adm_batch(recs, m, bufaddr(xat_raw), XAT_RAWN, out);
            i = 0;
            while i < m && i < XAT_B fuel 300 {
                let f = xr_flags(recs + XR_SZ * i);
                if ph == 0 && ((f & XR_F_ADMIT) != 0 || ((f >> 8) & 255) != XadRej.Bal) {
                    xat_fail(41);
                }
                if ph == 0 && (f & XR_F_ADMIT) == 0 {
                    refused = wadd(refused, 1);
                }
                i = i + 1;
            }
            // the admitted ones: general tier, no index; then out of the pool
            let k = xe_adm_pop(buf, 256);
            if k != got || (ph == 0 && got != 0) || (ph == 1 && got != m) {
                xat_fail(42);
            }
            if k > 256 {
                return xat_fail(49);
            }
            let j = 0;
            while j < k && j < 256 fuel 256 {
                let d = xe_adm_rec(xad_ld32(buf, 256, j));
                if (xr_flags(d) & XR_F_HOT) != 0 || xr_sender_idx(d) != XR_NOIDX || xr_recip_idx(d) != XR_NOIDX {
                    xat_fail(43);
                }
                general = wadd(general, 1);
                j = j + 1;
            }
            xe_adm_fin(buf, k);
            done = wadd(done, m);
        }
        if xai_count() != 0 {
            xat_fail(44);
        }
        ph = ph + 1;
    }
    // a funded new sender, twice: hot, it and its recipient indexed once
    xat_base = 1000;
    xat_head();
    let t = 0;
    while t < 2 fuel 2 {
        xat_frec(0, 2000000 + 2 * t, 1000000000, 1);
        let r = recs;
        store64(r + XR_SENDER, 0x40 | (2000000 << 8));
        if xe_adm_batch(recs, 1, bufaddr(xat_raw), XAT_RAWN, out) != 1 || xe_adm_pop(buf, 256) != 1 {
            xat_fail(45);
        }
        let d = xe_adm_rec(xad_ld32(buf, 256, 0));
        let si = xr_sender_idx(d);
        if (xr_flags(d) & XR_F_HOT) == 0 || si >= XAD_NOIX || si != xai_find(recs + XR_SENDER) || xr_recip_idx(d) >= XAD_NOIX {
            xat_fail(46);
        }
        t = t + 1;
    }
    if xai_count() != 3 {
        xat_fail(47);
    }
    put('x'); put('e'); put('_'); put('a'); put('d'); put('m'); put(' '); put('f'); put('r'); put('e'); put('s'); put('h');
    put(' '); put('n'); put('='); put_num(n);
    put(' '); put('r'); put('e'); put('f'); put('u'); put('s'); put('e'); put('d'); put('='); put_num(refused);
    put(' '); put('g'); put('e'); put('n'); put('e'); put('r'); put('a'); put('l'); put('='); put_num(general);
    put(' '); put('i'); put('d'); put('x'); put('='); put_num(xai_count());
    put(' '); put('o'); put('k'); put('='); put_num(xat_bad == 0);
    put(10);
    flush();
    return xat_bad != 0;
}

@total fn xat_head() -> u64 {
    xe_adm_head(xat_now, xat_base, xat_cap);
    xat_hok = 1;
    return 0;
}

fn main() -> u64 {
    let seed = xat_num(1, 1);
    let n = xat_num(2, 20000);
    let full = xat_num(3, 0);
    let cap = xat_num(4, XAT_CAPMAX);
    if cap < XAD_PMIN0 || cap > XAT_CAPMAX {
        cap = XAT_CAPMAX;
    }
    xat_x = wadd(xat_mix(seed), 1);
    // a verdict keeps the calldata's offset (odd and even) and drops a stale code
    let fo = 0;
    while fo < 2 fuel 2 {
        let r0 = bufaddr(xat_recs);
        let off = 77 + fo;
        let fl = XR_F_HOT | XR_F_SENDER | XR_F_ADMIT | (XR_K_MEMO << XR_K_SHIFT) | (9 << 8) | (off << XR_CD_SHIFT);
        xr_set_colf(r0, 1, 2, fl);
        xad_refuse(r0, XadRej.Full);
        let g = xr_flags(r0);
        if ((g >> XR_CD_SHIFT) & 4095) != off || ((g >> 8) & 255) == 9 || (g & XR_F_ADMIT) != 0 || ((g >> XR_K_SHIFT) & 15) != XR_K_MEMO {
            xat_fail(15);
        }
        let h = (fl & XAD_FLKEEP) | XR_F_ADMIT;
        if ((h >> XR_CD_SHIFT) & 4095) != off || ((h >> 8) & 255) != 0 || (h & XR_F_ADMIT) == 0 {
            xat_fail(16);
        }
        fo = fo + 1;
    }
    // 128-bit fees
    let k = 0;
    while k < 4000 fuel 4000 {
        let g = xat_rnd() >> (xat_rnd() % 64);
        let m = xat_rnd() >> (xat_rnd() % 64);
        if xat_fee_ok(g, m) == 0 {
            xat_fail(13);
        }
        k = k + 1;
    }
    if xat_fee_ok(18446744073709551615, 18446744073709551615) == 0 || xat_fee_ok(300000, 100000000000) == 0 || xad_fee(300000, 100000000000) != 30000 {
        xat_fail(14);
    }
    let maxa = 524288;
    if full == 3 {
        maxa = 1024;                // xat_fresh: an index its new senders would fill
    }
    if xai_plan(1048576) != 0 || xm_open(XO_POP) != 0 || xai_init(maxa, seed) != 0 {
        xat_fail(21);
        return 1;
    }
    if xe_adm_init(bufaddr(xat_mem), XAT_MEMB, cap) != 0 || xe_adm_cap() != cap {
        xat_fail(22);
        return 1;
    }
    xat_tcol[0] = 1;
    xat_tcol[1] = 2;
    xat_ntk = 2;
    let s = 0;
    while s < XAT_S fuel 16 {
        xat_bal[s] = 5000000 + xat_rnd() % 50000000;
        if full >= 1 {
            xat_bal[s] = 100000000000000;
        }
        s = s + 1;
    }
    xat_now = 1000;
    xat_base = 0;
    xat_cap = 0;
    xat_rid = 2;
    if full == 2 {
        return xat_caps(n);
    }
    if full == 3 {
        return xat_fresh(n);
    }
    let done = 0;
    let round = 0;
    while done < n && round < 10000000 fuel 10000000 {
        round = round + 1;
        if round == 3 {
            xat_head();             // the first rounds have no head: refused
        }
        let m = 1 + xat_rnd() % XAT_B;
        if m > n - done {
            m = n - done;
        }
        xat_rc = 0;
        let i = 0;
        while i < m && i < XAT_B fuel 300 {
            let kind = xat_rnd() % 100;
            if full == 1 {
                kind = 0;
            }
            xat_put(i, kind);
            i = i + 1;
        }
        xat_run(m);
        done = wadd(done, m);
        if full == 1 {
            continue;
        }
        // the leader
        xat_pop(xat_rnd() % 320);
        let r = xat_rnd() % 8;
        if r < 2 {
            xat_requeue(1 + xat_rnd() % 3);
        } else if r < 6 {
            xat_finalize(xat_rnd() % 320, xat_rnd() % 2);
        }
        if xat_rnd() % 4 == 0 {
            let cs = xat_rnd() % XAT_S;
            xat_bal[cs] = wadd(xat_bal[cs], xat_rnd() % 40000000);   // a committed credit
        }
        if xat_rnd() % 8 == 0 && xat_hok == 1 {
            xat_now = wadd(xat_now, 1 + xat_rnd() % 10);
            if xat_rnd() % 4 == 0 {
                xat_base = xat_rnd() % 2000000000;
            }
            if xat_rnd() % 4 == 0 {
                xat_cap = 0;
                if xat_rnd() % 2 == 0 {
                    xat_cap = 50000 + xat_rnd() % 60000;
                }
            }
            xat_head();
        }
        xat_check();
    }
    xat_full = xe_adm_pooled();
    // drain: pop everything, finalize everything
    let it = 0;
    while (xat_np != 0 || xat_nf != 0) && it < 100000 fuel 100000 {
        xat_pop(4096);
        xat_finalize(4096, it % 2);
        xat_check();
        it = it + 1;
    }
    xat_check();
    let np = xe_adm_audit();
    if np != 0 || xad_aud_deb != 0 || xad_aud_bad != 0 || xe_adm_pooled() != 0 {
        xat_fail(15);
    }
    if full == 1 && (xat_full != cap || xat_codes[XadRej.Full] == 0) {
        xat_fail(16);
    }
    // the token columns: pathUSD 0, AlphaUSD 1, then two of 3..6 first come,
    // the rest (the policy token 2 and an unseen 7 too) none, once all four are taken
    if xat_ntk == 4 {
        let t = 0;
        while t < 8 fuel 8 {
            xat_addr(0x20, 0xc0, t);
            let want = XR_NOCOL;
            if xat_tcol[t] != 0 {
                want = wsub(xat_tcol[t], 1);
            }
            if xe_adm_tcol(bufaddr(xat_a)) != want {
                xat_fail(17);
            }
            t = t + 1;
        }
    }
    if full == 0 && n >= 20000 && (xat_ntk != 4 || xat_nocol == 0 || xat_noix == 0) {
        xat_fail(18);
    }
    if full == 0 && n >= 20000 {
        // every refusal the stream aims at happened
        let c = 1;
        while c <= XadRej.Head && c < 16 fuel 16 {
            if c != XadRej.Full && c != XadRej.Idx && xat_codes[c] == 0 {
                xat_fail(2000 + c);
            }
            c = c + 1;
        }
    }
    let ok = xat_bad == 0;
    put('x'); put('e'); put('_'); put('a'); put('d'); put('m');
    put(' '); put('s'); put('e'); put('e'); put('d'); put('='); put_num(seed);
    put(' '); put('n'); put('='); put_num(n);
    put(' '); put('a'); put('d'); put('m'); put('i'); put('t'); put('t'); put('e'); put('d'); put('='); put_num(xat_adm);
    put(' '); put('r'); put('e'); put('f'); put('u'); put('s'); put('e'); put('d'); put('='); put_num(xat_ref);
    put(' '); put('p'); put('o'); put('p'); put('p'); put('e'); put('d'); put('='); put_num(xat_pop);
    put(' '); put('r'); put('e'); put('q'); put('u'); put('e'); put('u'); put('e'); put('d'); put('='); put_num(xat_req);
    put(' '); put('f'); put('i'); put('n'); put('='); put_num(xat_fin);
    put(' '); put('c'); put('o'); put('d'); put('e'); put('s'); put('=');
    let c2 = 1;
    while c2 < 14 fuel 14 {
        put_num(xat_codes[c2]);
        if c2 < 13 {
            put(',');
        }
        c2 = c2 + 1;
    }
    put(' '); put('b'); put('a'); put('d'); put('='); put_num(xat_bad);
    put(' '); put('o'); put('k'); put('='); put_num(ok);
    put(10);
    flush();
    if ok {
        return 0;
    }
    return 1;
}
