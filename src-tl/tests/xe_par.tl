// xe_par: xe's sharded parallel kernel (src-tl/xe/xe_par.tl) against its
// serial twin (xe_ser_block: the kernel's xe_batch), on generated blocks
// with conflicts: shared recipients, senders running out, recipients at 0,
// balances near 2^128, duplicate and replayed hashes, ring evictions (live
// and expired, of hashes inserted again in the same block or earlier),
// ring wrap, colliding seen tags and seen runs that cross the shards'
// ranges. Five copies of the kernel state step in lockstep: S runs every
// block serially, C1, C2, C3 and C8 run it with xe_par_block on 1, 2, 3 and
// 8 shards of one pool (8 processes). Per block:
//   - the parallel result is 0 exactly when the reference (xpt_ref, the
//     conservative conditions written out again over plain arrays) flags
//     nothing, else 1 + the reference's first flag, for every P;
//   - a flagged run leaves its state as it was (digest), and the state
//     then runs the block serially (the protocol);
//   - an unflagged run's state digest and every transaction's status, gas
//     and fee equal S's, and every serial transaction is XeStat.Ok;
//   - before a flag, phase A's status, gas and fee equal the serial run's;
//   - the write set (on alternate blocks) names each key once with its
//     final value.
// Half the blocks are built (the reference's flagged transactions dropped
// one by one), so most of them run unflagged. Every 25 blocks (a chain) the
// seen cells of the tracked windows are compared logically and checked
// reachable.
//
//   xe_par [BLOCKS [MUTANT [MARGIN]]]   BLOCKS 400 by default; MUTANT 1-3
//       breaks the kernel (xe_par.tl xy_k_mut: 1 no recipient zero rule,
//       2 inserts before evictions, 3 no sender zero rule) and must fail;
//       MARGIN forces seen ops within that many cells of a range end to L
//       (default: chains alternate 0, 48 and 600000)
//
// Exit 1 on a mismatch, 2 when a case the test relies on never occurred.

const XPT_NS = 5;
const XPT_MAXA = 512;
const XPT_MAXN = 256;
const XPT_PER = 25;
const XPT_W = 8192;
const XPT_RING0 = 2999700;
const XPT_NOW0 = 1800000000;
const XPT_BF = 10000000000;
const XPT_MAXF = 20000000000;
const XPT_GL = 100000;
const XPT_BADA = 2097157;          // XE_MAXA + 5: a sender or recipient past the table
const XPT_HALT = 77;

var xpt_stp: [u64; 5];
var xpt_tmp: [u64; 4];
var xpt_hg: [u64; 64];             // per token, accounts with a balance near 2^128
var xpt_hgn: [u64; 4];
var xpt_rec4: [u64; 256];          // the last executed block's hashes (up to 64)
@range(64) var xpt_nrec: u64;
var xpt_blkp: u64;                 // the slab: XPT_MAXN records (XR), shared
var xpt_refp: u64;                 // the block's refs: XPT_MAXN u32, shared
var xpt_resp: u64;                 // its result cells: XPT_MAXN, shared
var xpt_rng: u64;
@range(511) var xpt_na: u64;       // accounts 0..na-1; the fee manager is na
var xpt_out: [u64; 2560];          // (state, j): result cell, fee (xe_res_fee)
var xpt_old: [u64; 1024];          // j: the hash at its ring slot before the block
var xpt_hseen: [u64; 1024];        // hashes recently generated (for tag collisions)
var xpt_hn: u64;
var xpt_dg: [u64; 4];
var xpt_dgs: [u64; 4];
var xpt_mis: u64;
var xpt_prn: u64;
var xpt_c: [u64; 32];
var xpt_fr: [u64; 16];             // reference first flags by reason
var xpt_fall: [u64; 16];           // reference flags by reason, every position
var xpt_blk: u64;
var xpt_chain: u64;
var xpt_wsmark: [u64; 2048];       // (acct, tok) -> block + 1, the ws duplicate check

// reference model scratch
var xr0_dlo: [u64; 2052];
var xr0_dhi: [u64; 2052];
var xr0_clo: [u64; 2052];
var xr0_chi: [u64; 2052];
var xr0_cmin: [u64; 2052];
var xr0_cov: [u64; 2052];
var xr0_stop: [u64; 513];
var xr0_pass: [u64; 256];
var xr0_act: [u64; 256];
var xr0_flag: [u64; 256];
var xr0_why: [u64; 256];
var xr0_ev: [u64; 256];

const XPT_N_BLOCKS = 0;
const XPT_N_FLAGGED = 1;
const XPT_N_CLEAN = 2;
const XPT_N_MULTI = 3;
const XPT_N_DEFER = 4;
const XPT_N_EVINS = 5;             // evicted then inserted again, unflagged
const XPT_N_WRAP = 6;
const XPT_N_EVICT = 7;
const XPT_N_TXS = 8;
const XPT_N_WS = 9;
const XPT_N_SEENCHK = 10;
const XPT_N_REVERT = 11;           // serial reverts in flagged blocks

var xpt_lab: [u8; 512] = "xe_par blocks= mutant= checks= mismatches= flagged= clean= multi= deferred= evict_insert= wraps= evictions= txs= ws_entries= seen_cells= reverts= flags: MISMATCH chain= block= P= tx= prop= COVERAGE ";
const XPT_LABN = 512;

@trusted("xpt_stp[k] is 0 or an XE_BYTES-byte shared mapping main made (xo_map), k checked below XPT_NS; halts on 0") @span(return, XE_BYTES) fn xpt_s(k: u64) -> u64 {
    if k >= XPT_NS || xpt_stp[k] == 0 {
        exit(XPT_HALT);
    }
    return xpt_stp[k];
}

// Ref j of the block (u32).
@trusted("xpt_refp is the XPT_MAXN * 4-byte shared ref array main made; j checked below XPT_MAXN; halts on 0") fn xpt_ref_at(j: u64) -> u64 {
    if j >= XPT_MAXN || xpt_refp == 0 {
        exit(XPT_HALT);
    }
    let a = xpt_refp + 4 * j;
    return load8(a) | (load8(a + 1) << 8) | (load8(a + 2) << 16) | (load8(a + 3) << 24);
}

@trusted("xpt_refp is the XPT_MAXN * 4-byte shared ref array main made; j checked below XPT_MAXN; halts on 0") fn xpt_ref_set(j: u64, v: u64) -> u64 {
    if j >= XPT_MAXN || xpt_refp == 0 {
        exit(XPT_HALT);
    }
    let a = xpt_refp + 4 * j;
    store8(a, v & 255);
    store8(a + 1, (v >> 8) & 255);
    store8(a + 2, (v >> 16) & 255);
    store8(a + 3, (v >> 24) & 255);
    return 0;
}

// The record (XR) of position j: the slab's record its ref names.
@trusted("xpt_blkp is the XPT_MAXN * XR_SZ-byte shared slab main made; the ref is checked below XPT_MAXN; halts on 0") @span(return, XR_SZ) fn xpt_r(j: u64) -> u64 {
    let q = xpt_ref_at(j);
    if q >= XPT_MAXN || xpt_blkp == 0 {
        exit(XPT_HALT);
    }
    return xpt_blkp + XR_SZ * q;
}

// Position j's result cell.
@trusted("xpt_resp is the XPT_MAXN * XE_RES-byte shared result array main made; j checked below XPT_MAXN; halts on 0") @span(return, XE_RES) fn xpt_cell(j: u64) -> u64 {
    if j >= XPT_MAXN || xpt_resp == 0 {
        exit(XPT_HALT);
    }
    return xpt_resp + XE_RES * j;
}

// The slab, refs and result cells whole, for xe_ser_block and xy_par.
@trusted("xpt_blkp is the XPT_MAXN * XR_SZ-byte (65,536) shared slab main made; halts on 0") @span(return, 65536) fn xpt_slab() -> u64 {
    if xpt_blkp == 0 {
        exit(XPT_HALT);
    }
    return xpt_blkp;
}

@trusted("xpt_refp is the XPT_MAXN * 4-byte (1,024) shared ref array main made; halts on 0") @span(return, 1024) fn xpt_refs() -> u64 {
    if xpt_refp == 0 {
        exit(XPT_HALT);
    }
    return xpt_refp;
}

@trusted("xpt_resp is the XPT_MAXN * XE_RES-byte (2,048) shared result array main made; halts on 0") @span(return, 2048) fn xpt_res() -> u64 {
    if xpt_resp == 0 {
        exit(XPT_HALT);
    }
    return xpt_resp;
}

// A new block's refs: a permutation of the slab's slots (odd stride, an
// offset), so a position is not its slot.
fn xpt_perm() -> u64 {
    let a = (xpt_next() % XPT_MAXN) | 1;
    let b = xpt_next() % XPT_MAXN;
    let j = 0;
    while j < XPT_MAXN fuel XPT_MAXN {
        xpt_ref_set(j, wadd(wmul(a, j), b) % XPT_MAXN);
        j = j + 1;
    }
    return 0;
}

@total fn xpt_inc(k: u64, v: u64) -> u64 {
    if k < 32 {
        xpt_c[k] = wadd(xpt_c[k], v);
    }
    return 0;
}

@total fn xpt_get(k: u64) -> u64 {
    if k < 32 {
        return xpt_c[k];
    }
    return 0;
}

@total fn xpt_next() -> u64 {
    xpt_rng = wadd(xpt_rng, 0x9e3779b97f4a7c15);
    let z = xpt_rng;
    z = wmul(z ^ (z >> 30), 0xbf58476d1ce4e5b9);
    z = wmul(z ^ (z >> 27), 0x94d049bb133111eb);
    return z ^ (z >> 31);
}

@total fn xpt_below(n: u64) -> u64 {
    if n == 0 {
        return 0;
    }
    return xpt_next() % n;
}

@total fn xpt_mix(h: u64, v: u64) -> u64 {
    return xy_mix(wadd(wmul(h, 0x9e3779b97f4a7c15), v));
}

// ---- output ----

@total fn xpt_word(k: u64) -> u64 {
    let w = 0;
    let i = 0;
    while i < XPT_LABN fuel XPT_LABN {
        let ch = xpt_lab[i];
        if ch == 0 {
            return 0;
        }
        if ch == ' ' {
            if w == k {
                return 0;
            }
            w = wadd(w, 1);
        } else if w == k {
            put(ch);
        }
        i = i + 1;
    }
    return 0;
}

@total fn xpt_kv(k: u64, v: u64) -> u64 {
    put(' ');
    xpt_word(k);
    put_num(v);
    return 0;
}

fn xpt_bad(prop: u64, p: u64, j: u64) -> u64 {
    xpt_mis = wadd(xpt_mis, 1);
    if xpt_prn >= 12 {
        return 0;
    }
    xpt_prn = xpt_prn + 1;
    xpt_word(17);
    xpt_kv(18, xpt_chain);
    xpt_kv(19, xpt_blk);
    xpt_kv(20, p);
    xpt_kv(21, j);
    xpt_kv(22, prop);
    put('\n');
    flush();
    return 0;
}

// The decimal at argument i, or d.
fn xpt_arg(i: u64, d: u64) -> u64 {
    if argc() <= i {
        return d;
    }
    let p = sys_argv(i);
    let v = 0;
    let k = 0;
    while k < 18 && k < sys_n fuel 18 {
        let c = load8(p + k);
        if c < '0' || c > '9' || v > 100000000000000 {
            return d;
        }
        v = v * 10 + (c - '0');
        k = k + 1;
    }
    return v;
}

// ---- state setup ----

@total fn xpt_shards(k: u64) -> u64 {
    if k == 1 {
        return 1;
    }
    if k == 2 {
        return 2;
    }
    if k == 3 {
        return 3;
    }
    return 8;
}

@total @span(m, XE_BYTES) @pre(tok < XE_NTOK && a < XE_MAXA) fn xpt_setbal(m: u64, tok: u64, a: u64, lo: u64, hi: u64) -> u64 {
    let b = m + XE_COLB * tok + 16 * a;
    store64(b, lo);
    store64(b + 8, hi);
    return 0;
}

// A home cell: mostly a dense low window, else just below a range end of
// some P (runs there cross into the next shard's range, or wrap).
@total fn xpt_home() -> u64 {
    let r = xpt_below(100);
    if r < 60 {
        return xpt_below(262144);
    }
    let b = xpt_below(10);
    let e = 8388608;
    if b < 7 {
        e = 1048576 * (b + 1);
    } else if b == 7 {
        e = 2796203;
    } else if b == 8 {
        e = 5592406;
    }
    return wsub(e, 1 + xpt_next() % 48);
}

// A fresh hash at h: its first word places its home; one in ten shares an
// earlier hash's first word (the same tag, so lookups compare through the
// ring).
@total @span(h, 32) fn xpt_hash(h: u64) -> u64 {
    let w0 = (xpt_next() & 0xFFFFE00000000000) | (xpt_home() << 22) | (xpt_next() & 4194303);
    if xpt_hn > 16 && xpt_below(10) == 0 {
        w0 = xpt_hseen[xpt_below(xpt_hn) & 1023];
    }
    xpt_hseen[xpt_hn & 1023] = w0;
    if xpt_hn < 1024 {
        xpt_hn = xpt_hn + 1;
    }
    store64(h, w0);
    store64(h + 8, xpt_next());
    store64(h + 16, xpt_next());
    store64(h + 24, xpt_next());
    return 0;
}

// A new world in every state: na accounts with balances from 0 to near
// 2^128 in all four tokens, the fee manager, token configs and flags.
fn xpt_world() -> u64 {
    let na = 8 + (xpt_next() % 5) * 40;
    if xpt_below(4) == 0 {
        na = 3 + xpt_next() % 4;
    }
    if na >= XPT_MAXA - 2 {
        na = XPT_MAXA - 2;
    }
    xpt_na = na;
    let hz = 0;
    while hz < 4 fuel 4 {
        xpt_hgn[hz] = 0;
        hz = hz + 1;
    }
    let fmbig = xpt_below(4);
    // balances drawn once, written to every state
    let a = 0;
    while a <= na && a < XPT_MAXA fuel XPT_MAXA {
        let tok = 0;
        while tok < XE_NTOK fuel XE_NTOK {
            let r = xpt_below(100);
            let lo = 0;
            let hi = 0;
            if r < 8 {
                lo = 0;
            } else if r < 30 {
                lo = 1 + xpt_next() % 3000;
            } else if r < 94 {
                lo = 1000000 + xpt_next() % 1000000000000;
            } else {
                lo = xpt_next();
                hi = 18446744073709551615 - xpt_next() % 3;
                let hn = xpt_hgn[tok];
                if hn < 16 && a < na {
                    xpt_hg[16 * tok + hn] = a;
                    xpt_hgn[tok] = hn + 1;
                }
            }
            if a == na && tok == 1 && fmbig == 0 {
                lo = 18446744073709551615 - xpt_next() % 100000;
                hi = 18446744073709551615;
            }
            let k = 0;
            while k < XPT_NS fuel XPT_NS {
                xpt_setbal(xpt_s(k), tok, a, lo, hi);
                k = k + 1;
            }
            tok = tok + 1;
        }
        a = a + 1;
    }
    // flags: the fee manager slow, one account with a receive policy, one
    // slow, one wide (when there are enough)
    let pol = 0;
    let slw = 0;
    if na > 0 && na < XPT_MAXA {
        pol = xpt_next() % na;
        slw = xpt_next() % na;
    }
    let k = 0;
    while k < XPT_NS fuel XPT_NS {
        let m = xpt_s(k);
        let i = 0;
        while i <= na && i < XPT_MAXA fuel XPT_MAXA {
            store8(m + XE_FLG + i, 0);
            i = i + 1;
        }
        if na > 6 {
            store8(m + XE_FLG + pol, XF_POLICY);
            store8(m + XE_FLG + slw, XF_SLOW);
        }
        store8(m + XE_FLG + na, XF_SLOW);
        let mi = m + XE_MISC;
        store64(mi + XM_FM, na);
        store64(mi + XM_PARTS, 7);
        store64(mi + XM_BASEFEE, XPT_BF);
        store64(mi + XM_GASLIM, 30000000);
        store64(mi + XM_CFG, XC_PLAIN | XC_FEE);
        store64(mi + XM_CFG + 8, XC_PLAIN | XC_FEE);
        store64(mi + XM_CFG + 16, XC_PLAIN);
        store64(mi + XM_CFG + 24, 0);
        k = k + 1;
    }
    return 0;
}

// Prefill the XPT_W ring slots ahead of the pointer, identically in every
// state: a hash (most expired, some live, some with no seen cell) or empty.
fn xpt_prefill() -> u64 {
    // the pointer a little before the ring's end, so a chain wraps it
    let p0 = XE_RN - 30 - xpt_next() % 300;
    let kk = 0;
    while kk < XPT_NS fuel XPT_NS {
        store64(xpt_s(kk) + XE_MISC + XM_PTR, p0);
        kk = kk + 1;
    }
    let m0 = xpt_s(0);
    let ptr = load64(m0 + XE_MISC + XM_PTR);
    let now = load64(m0 + XE_MISC + XM_NOW);
    let q = 0;
    while q < XPT_W fuel XPT_W {
        let slot = wadd(ptr, q) % XE_RN;
        let r = xpt_below(100);
        let ex = wsub(now, 1 + xpt_next() % 100000);
        if r < 80 && xpt_below(150) == 0 {
            ex = wadd(now, 1 + xpt_next() % 60);
        } else if r >= 80 {
            ex = 0;
        }
        let fill = 0;
        if r < 84 {
            fill = 1;
            xpt_hash(xpt_tmp);
        }
        let k = 0;
        while k < XPT_NS fuel XPT_NS {
            let m = xpt_s(k);
            let rp = m + XE_RING + 32 * slot;
            if xe_zero32(rp) == 0 {
                let c = xe_seen_find(m, rp);
                if c != 0 && c <= XE_SCAP {
                    xe_seen_del(m, c - 1);
                }
            }
            if fill == 1 {
                store64(rp, xpt_tmp[0]);
                store64(rp + 8, xpt_tmp[1]);
                store64(rp + 16, xpt_tmp[2]);
                store64(rp + 24, xpt_tmp[3]);
            } else {
                store64(rp, 0);
                store64(rp + 8, 0);
                store64(rp + 16, 0);
                store64(rp + 24, 0);
            }
            if fill == 1 && ex != 0 {
                xe_seen_put(m, rp, slot, ex);
            }
            k = k + 1;
        }
        q = q + 1;
    }
    return 0;
}


// Calldata tokens of transfer(to, amount) (EIP-7623: a zero byte 1, any
// other 4), as xe_kernbench's.
@total fn xpt_tokens(lo: u64, hi: u64) -> u64 {
    let nz = 0;
    let x = lo;
    let i = 0;
    while i < 8 fuel 8 {
        if (x & 255) != 0 && nz < 16 {
            nz = nz + 1;
        }
        x = x >> 8;
        i = i + 1;
    }
    let y = hi;
    let k = 0;
    while k < 8 fuel 8 {
        if (y & 255) != 0 && nz < 16 {
            nz = nz + 1;
        }
        y = y >> 8;
        k = k + 1;
    }
    return 16 + 12 + 80 + (32 - nz) + 4 * nz;
}

@total fn xpt_oget(k: u64, j: u64, w: u64) -> u64 {
    if k >= XPT_NS || j >= XPT_MAXN || w >= 2 {
        return 0;
    }
    return xpt_out[512 * k + 2 * j + w];
}

fn xpt_save(k: u64, n: u64) -> u64 {
    let j = 0;
    while j < n && j < XPT_MAXN fuel XPT_MAXN {
        if k < XPT_NS {
            let c = load64(xpt_cell(j));
            xpt_out[512 * k + 2 * j] = c;
            xpt_out[512 * k + 2 * j + 1] = xe_res_fee(xpt_s(k), xpt_r(j), c);
        }
        j = j + 1;
    }
    return 0;
}

// The ring slot of position j (from S's pointer).
fn xpt_slot(j: u64) -> u64 {
    return wadd(load64(xpt_s(0) + XE_MISC + XM_PTR), j) % XE_RN;
}

// The hash at src into h, unless it is zero.
@total @span(h, 32, src, 32) fn xpt_copyh(h: u64, src: u64) -> u64 {
    let a = load64(src);
    let b = load64(src + 8);
    let c = load64(src + 16);
    let d = load64(src + 24);
    if (a | b | c | d) != 0 {
        store64(h, a);
        store64(h + 8, b);
        store64(h + 16, c);
        store64(h + 24, d);
    }
    return 0;
}

// Generate n records into the block buffer (n <= XPT_MAXN).
fn xpt_gen(n: u64) -> u64 {
    let m = xpt_s(0);
    let mi = m + XE_MISC;
    let now = load64(mi + XM_NOW);
    let na = xpt_na;
    let j = 0;
    while j < n && j < XPT_MAXN fuel XPT_MAXN {
        let r = xpt_r(j);
        let s = xpt_below(na);
        let t = xpt_below(na);
        if xpt_below(100) == 0 {
            t = s;
        }
        if xpt_below(100) == 0 {
            t = na;
        }
        if xpt_below(200) == 0 {
            s = na;
        }
        if xpt_below(300) == 0 {
            s = XPT_BADA;
        }
        if xpt_below(300) == 0 {
            t = XPT_BADA;
        }
        let x = xpt_below(100);
        let tok = 3;
        if x < 40 {
            tok = 0;
        } else if x < 70 {
            tok = 1;
        } else if x < 98 {
            tok = 2;
        }
        let y = xpt_below(100);
        let ftk = 2;
        if y < 60 {
            ftk = 0;
        } else if y < 98 {
            ftk = 1;
        }
        let z = xpt_below(100);
        let lo = 0;
        let hi = 0;
        if z < 8 {
            lo = 0;
        } else if z < 70 {
            lo = 1 + xpt_next() % 2000;
        } else if z < 82 {
            // the sender's whole committed balance: its bound reaches 0
            if s < XE_MAXA && tok < XE_NTOK {
                lo = load64(m + XE_COLB * tok + 16 * s);
                hi = load64(m + XE_COLB * tok + 16 * s + 8);
            }
        } else if z < 96 {
            lo = 1 + xpt_next() % 1000000000;
        } else {
            lo = xpt_next();
            hi = xpt_next() % 3;
        }
        let gl = XPT_GL;
        let g2 = xpt_below(100);
        if g2 < 1 {
            gl = 30000;
        } else if g2 < 2 {
            gl = 40000;
        }
        let maxf = XPT_MAXF;
        if xpt_below(100) == 0 {
            maxf = XPT_BF - 1;
        }
        let prio = maxf;
        if xpt_below(3) == 0 {
            prio = xpt_below(maxf);
        }
        let vb = wadd(now, 1 + xpt_next() % 29);
        let v2 = xpt_below(100);
        if v2 < 15 {
            vb = wadd(now, 1 + xpt_next() % 299);
        }
        if v2 < 1 {
            vb = now;
        } else if v2 < 2 {
            vb = wadd(now, 301);
        }
        let adm = 0;
        if xpt_below(200) == 0 {
            adm = 1;
        }
        // two accounts near 2^128 in one token: the credit overflows
        if xpt_below(100) < 3 && tok < 3 {
            let hn = xpt_hgn[tok];
            if hn >= 2 && hn <= 16 {
                s = xpt_hg[16 * tok + xpt_next() % hn];
                t = xpt_hg[16 * tok + xpt_next() % hn];
                lo = xpt_next();
                hi = 3;
            }
        }
        // an admitted hot transfer (XR); adm: a refusal code, past the kernel
        let w = 0;
        while w < 32 fuel 32 {
            store64(r + 8 * w, 0);
            w = w + 1;
        }
        xr_set_idx(r, s, t);
        xr_set_colf(r, tok, ftk, XE_XF_WANT | (XR_K_TRANSFER << XR_K_SHIFT) | (adm << 8));
        store64(r + XR_AMT, lo);
        store64(r + XR_AMT + 8, hi);
        store64(r + XR_GAS, gl);
        store64(r + XR_MAXFEE, maxf);
        store64(r + XR_PRIO, prio);
        store64(r + XR_VB, vb);
        let tk = xpt_tokens(lo, hi);
        xr_set_len(r, 0, 34000 + 4 * (tk & 255));
        // the hash: fresh, else a copy of an earlier one in the block, of
        // a ring slot this block evicts, or of one past the block
        let h = r + XR_REPLAY;
        xpt_hash(h);
        let hx = xpt_below(100);
        if hx < 6 && j > 0 {
            xpt_copyh(h, xpt_r(xpt_below(j)) + XR_REPLAY);
        } else if hx < 14 && j > 0 {
            // evicted at an earlier position (allowed when expired)
            xpt_copyh(h, xpt_s(0) + XE_RING + 32 * xpt_slot(xpt_below(j)));
        } else if hx < 16 {
            xpt_copyh(h, xpt_s(0) + XE_RING + 32 * xpt_slot(xpt_below(n)));
        } else if hx < 20 {
            // a hash far past the block: reinserted, it sits in two slots
            xpt_copyh(h, xpt_s(0) + XE_RING + 32 * xpt_slot(6400 + xpt_next() % 1792));
        } else if hx < 25 && j + 1 < n {
            // evicted at a later position: the insert comes first
            xpt_copyh(h, xpt_s(0) + XE_RING + 32 * xpt_slot(wadd(j + 1, xpt_below(wsub(n, j + 1)))));
        } else if hx < 28 && xpt_nrec > 0 {
            // a recent block's hash: a replay while it is live
            let q = (xpt_next() % xpt_nrec) & 63;
            xpt_tmp[0] = xpt_rec4[4 * q];
            xpt_tmp[1] = xpt_rec4[4 * q + 1];
            xpt_tmp[2] = xpt_rec4[4 * q + 2];
            xpt_tmp[3] = xpt_rec4[4 * q + 3];
            xpt_copyh(h, xpt_tmp);
        }
        j = j + 1;
    }
    return 0;
}

// ---- the reference: the conservative conditions over plain arrays ----

@total fn xpt_ix(a: u64, tok: u64) -> u64 {
    if a > XPT_MAXA || tok >= 4 {
        return 2048;
    }
    return 4 * a + tok;
}

var xpt_nevins: u64;               // evict-then-insert pairs the last reference saw

// 1 + the first position the conservative check flags, or 0. Reads S (the
// committed state; every state holds the same).
fn xpt_ref(n: u64) -> u64 {
    let m = xpt_s(0);
    let mi = m + XE_MISC;
    let now = load64(mi + XM_NOW);
    let bf = load64(mi + XM_BASEFEE);
    let glim = load64(mi + XM_GASLIM);
    xpt_nevins = 0;
    let i = 0;
    while i < 2052 fuel 2052 {
        xr0_dlo[i] = 0;
        xr0_dhi[i] = 0;
        xr0_clo[i] = 0;
        xr0_chi[i] = 0;
        xr0_cmin[i] = XE_U64;
        xr0_cov[i] = 0;
        i = i + 1;
    }
    let i1 = 0;
    while i1 < 513 fuel 513 {
        xr0_stop[i1] = 0;
        i1 = i1 + 1;
    }
    let j = 0;
    while j < n && j < XPT_MAXN fuel XPT_MAXN {
        xr0_pass[j] = 0;
        xr0_flag[j] = 0;
        xr0_why[j] = 0;
        xr0_ev[j] = 0;
        xr0_act[j] = 0;
        let r = xpt_r(j);
        let a0 = load64(r);
        let s = a0 & 4294967295;
        let t = a0 >> 32;
        let sk = 512;
        if s < 512 {
            sk = s;
        }
        if xr0_stop[sk] == 0 {
            let a1 = load64(r + XR_COLF);
            let tok = a1 & 65535;
            let ftk = (a1 >> 16) & 65535;
            let xf = a1 >> 32;
            let amlo = load64(r + XR_AMT);
            let amhi = load64(r + XR_AMT + 8);
            let gl = load64(r + XR_GAS);
            let maxf = load64(r + XR_MAXFEE);
            let prio = load64(r + XR_PRIO);
            let vb = load64(r + XR_VB);
            let intr = load64(r + XR_LEN) >> 32;
            let unch = 0;
            if (amlo | amhi) == 0 {
                unch = 1;
            }
            let why = 0;
            if s >= XE_MAXA || t >= XE_MAXA || tok >= 4 || ftk >= 4 || xf != (XE_XF_WANT | (XR_K_TRANSFER << XR_K_SHIFT)) || s == t {
                why = 1;
            } else if prio > maxf || maxf < bf || gl > glim || gl > XE_TXCAP || gl < intr || vb <= now || vb > wadd(now, XE_WINDOW) {
                why = 2;
            }
            let same = 0;
            let price = 0;
            let maxw = 0;
            let coll = 0;
            let actual = 0;
            if why == 0 && s < XE_MAXA && t < XE_MAXA && tok < 4 && ftk < 4 {
                if tok == ftk {
                    same = 1;
                }
                price = maxf;
                if wadd(bf, prio) < maxf {
                    price = wadd(bf, prio);
                }
                maxw = xe_spend(gl, maxf);
                coll = xe_spend(gl, price);
                let cfs = load64(mi + XM_CFG + 8 * ftk);
                let cts = load64(mi + XM_CFG + 8 * tok);
                if maxw == XE_U64 || maxw == 0 || coll == 0 || (cfs & XC_FEE) == 0 || (load8(m + XE_FLG + s) & 6) != 0 || (cts & XC_PLAIN) == 0 || load8(m + XE_FLG + t) != 0 {
                    why = 1;
                }
                // the call's gas, worked out again (docs/engine/xe_kernel_shape.md)
                let cg = 6246;
                if same == 1 {
                    cg = cg + 500;
                } else {
                    cg = cg + 8400;
                    if unch == 1 {
                        cg = cg + 100;
                    } else {
                        cg = cg + 2900;
                    }
                }
                if unch == 1 {
                    cg = cg + 100;
                } else {
                    cg = cg + 2900;
                }
                if why == 0 {
                    if wsub(gl, intr) < cg + XE_MARGIN {
                        why = 1;
                    } else {
                        let used = wadd(intr, cg);
                        actual = xe_spend(used, price);
                    }
                }
                if why == 0 {
                    let fi = xpt_ix(s, ftk);
                    let ti = xpt_ix(s, tok);
                    if fi >= 2048 || ti >= 2048 {
                        exit(XPT_HALT);
                    }
                    let blo = sbb(load64(m + XE_COLB * ftk + 16 * s), xr0_dlo[fi], 0);
                    let bhi = sbb(load64(m + XE_COLB * ftk + 16 * s + 8), xr0_dhi[fi], carry());
                    if bhi == 0 && blo < maxw {
                        why = 3;
                    } else {
                        let flo = sbb(blo, coll, 0);
                        let fhi = sbb(bhi, 0, carry());
                        if same == 0 {
                            flo = sbb(load64(m + XE_COLB * tok + 16 * s), xr0_dlo[ti], 0);
                            fhi = sbb(load64(m + XE_COLB * tok + 16 * s + 8), xr0_dhi[ti], carry());
                        }
                        if unch == 0 {
                            let nlo = sbb(flo, amlo, 0);
                            let nhi = sbb(fhi, amhi, carry());
                            if carry() != 0 {
                                why = 4;
                            } else if (nlo | nhi) == 0 {
                                why = 5;
                            }
                        }
                    }
                }
                if why == 0 {
                    if xe_seen_val(m, r + XR_REPLAY) > now {
                        why = 6;
                    }
                }
                if why == 0 {
                    let rp = m + XE_RING + 32 * xpt_slot(j);
                    if xe_zero32(rp) == 0 {
                        xr0_ev[j] = 1;
                        if xe_seen_val(m, rp) > now {
                            why = 7;
                        }
                    }
                }
                if why == 0 {
                    xr0_pass[j] = 1;
                    xr0_act[j] = actual;
                    let fi2 = xpt_ix(s, ftk);
                    let ti2 = xpt_ix(s, tok);
                    if fi2 >= 2048 || ti2 >= 2048 {
                        exit(XPT_HALT);
                    }
                    xr0_dlo[fi2] = adc(xr0_dlo[fi2], actual, 0);
                    xr0_dhi[fi2] = adc(xr0_dhi[fi2], 0, carry());
                    xr0_dlo[ti2] = adc(xr0_dlo[ti2], amlo, 0);
                    xr0_dhi[ti2] = adc(xr0_dhi[ti2], amhi, carry());
                }
            }
            if why != 0 {
                xr0_flag[j] = 1;
                xr0_why[j] = why;
                xr0_stop[sk] = 1;
                xr0_ev[j] = 0;
            }
        }
        j = j + 1;
    }
    // the recipients: committed above all their debits; no overflow
    let j2 = 0;
    while j2 < n && j2 < XPT_MAXN fuel XPT_MAXN {
        if xr0_pass[j2] == 1 {
            let r2 = xpt_r(j2);
            let t2 = load64(r2) >> 32;
            let tok2 = load64(r2 + XR_COLF) & 65535;
            let lo2 = load64(r2 + XR_AMT);
            let hi2 = load64(r2 + XR_AMT + 8);
            let ri = xpt_ix(t2, tok2);
            if (lo2 | hi2) != 0 && ri < 2048 && t2 < XE_MAXA && tok2 < XE_NTOK {
                let clo = load64(m + XE_COLB * tok2 + 16 * t2);
                let chi = load64(m + XE_COLB * tok2 + 16 * t2 + 8);
                if chi < xr0_dhi[ri] || (chi == xr0_dhi[ri] && clo <= xr0_dlo[ri]) {
                    xr0_flag[j2] = 1;
                    xr0_why[j2] = 8;
                }
                xr0_clo[ri] = adc(xr0_clo[ri], lo2, 0);
                xr0_chi[ri] = adc(xr0_chi[ri], hi2, carry());
                if carry() != 0 {
                    xr0_cov[ri] = 1;
                }
                if j2 < xr0_cmin[ri] {
                    xr0_cmin[ri] = j2;
                }
            }
        }
        j2 = j2 + 1;
    }
    let a = 0;
    while a <= xpt_na && a < XPT_MAXA fuel XPT_MAXA {
        let tk0 = 0;
        while tk0 < 4 fuel 4 {
            let ci = 4 * a + tk0;
            if (xr0_clo[ci] | xr0_chi[ci]) != 0 || xr0_cov[ci] != 0 {
                adc(load64(m + XE_COLB * tk0 + 16 * a), xr0_clo[ci], 0);
                adc(load64(m + XE_COLB * tk0 + 16 * a + 8), xr0_chi[ci], carry());
                if carry() != 0 || xr0_cov[ci] != 0 {
                    let cj = xr0_cmin[ci];
                    if cj < XPT_MAXN {
                        xr0_flag[cj] = 1;
                        xr0_why[cj] = 9;
                    }
                }
            }
            tk0 = tk0 + 1;
        }
        a = a + 1;
    }
    // the nonce exclusions among passing positions
    let j3 = 0;
    while j3 < n && j3 < XPT_MAXN fuel XPT_MAXN {
        if xr0_pass[j3] == 1 {
            let i3 = 0;
            while i3 < n && i3 < XPT_MAXN fuel XPT_MAXN {
                if xr0_pass[i3] == 1 && i3 != j3 {
                    if i3 < j3 && xe_eq32(xpt_r(i3) + XR_REPLAY, xpt_r(j3) + XR_REPLAY) == 1 {
                        xr0_flag[j3] = 1;
                        xr0_why[j3] = 10;
                    }
                    if xr0_ev[j3] == 1 && xe_eq32(xpt_r(i3) + XR_REPLAY, xpt_s(0) + XE_RING + 32 * xpt_slot(j3)) == 1 {
                        if i3 < j3 {
                            xr0_flag[j3] = 1;
                            xr0_why[j3] = 11;
                        } else {
                            xpt_nevins = wadd(xpt_nevins, 1);
                        }
                    }
                }
                i3 = i3 + 1;
            }
        }
        j3 = j3 + 1;
    }
    // the fee totals
    let fm = load64(mi + XM_FM);
    let tk = 0;
    while tk < 4 fuel 4 {
        let flo = 0;
        let fhi = 0;
        let first = XE_U64;
        let j4 = 0;
        while j4 < n && j4 < XPT_MAXN fuel XPT_MAXN {
            if xr0_pass[j4] == 1 && ((load64(xpt_r(j4) + XR_COLF) >> 16) & 65535) == tk {
                flo = adc(flo, xr0_act[j4], 0);
                fhi = adc(fhi, 0, carry());
                if first == XE_U64 {
                    first = j4;
                }
            }
            j4 = j4 + 1;
        }
        if first < XPT_MAXN && fm < XE_MAXA {
            adc(load64(m + XE_COLB * tk + 16 * fm), flo, 0);
            adc(load64(m + XE_COLB * tk + 16 * fm + 8), fhi, carry());
            let o1 = carry();
            adc(load64(mi + XM_COLL + 16 * tk), flo, 0);
            adc(load64(mi + XM_COLL + 16 * tk + 8), fhi, carry());
            if o1 != 0 || carry() != 0 {
                xr0_flag[first] = 1;
                xr0_why[first] = 12;
            }
        }
        tk = tk + 1;
    }
    let first = 0;
    let j5 = 0;
    while j5 < n && j5 < XPT_MAXN fuel XPT_MAXN {
        if xr0_flag[j5] == 1 {
            if first == 0 {
                first = j5 + 1;
            }
            let w5 = xr0_why[j5];
            if w5 < 16 {
                xpt_fall[w5] = wadd(xpt_fall[w5], 1);
            }
        }
        j5 = j5 + 1;
    }
    return first;
}

// ---- comparing states ----

// The seen value (expiry, 0 absent) of the 32-byte hash at h in state m.
@total @span(m, XE_BYTES, h, 32) fn xpt_seen(m: u64, h: u64) -> u64 {
    return xe_seen_val(m, h);
}

// State k's digest over what a block of n at ring pointer ptr can change:
// every balance of the world's accounts, the misc words, the block's ring
// slots, and the seen values of its hashes and of the hashes it evicted.
fn xpt_digest(k: u64, n: u64, ptr: u64) -> u64 {
    let m = xpt_s(k);
    let h = 0;
    let a = 0;
    while a <= xpt_na && a < XPT_MAXA fuel XPT_MAXA {
        let tok = 0;
        while tok < XE_NTOK fuel XE_NTOK {
            h = xpt_mix(h, load64(m + XE_COLB * tok + 16 * a));
            h = xpt_mix(h, load64(m + XE_COLB * tok + 16 * a + 8));
            tok = tok + 1;
        }
        a = a + 1;
    }
    let w = 0;
    while w < 48 fuel 48 {
        h = xpt_mix(h, load64(m + XE_MISC + 8 * w));
        w = w + 1;
    }
    let j = 0;
    while j < n && j < XPT_MAXN fuel XPT_MAXN {
        let slot = wadd(ptr, j) % XE_RN;
        let rp = m + XE_RING + 32 * slot;
        h = xpt_mix(h, load64(rp));
        h = xpt_mix(h, load64(rp + 24));
        h = xpt_mix(h, xpt_seen(m, xpt_r(j) + XR_REPLAY));
        let q = 0;
        while q < 4 fuel 4 {
            xpt_tmp[q] = xpt_old[4 * j + q];
            q = q + 1;
        }
        if (xpt_tmp[0] | xpt_tmp[1] | xpt_tmp[2] | xpt_tmp[3]) != 0 {
            h = xpt_mix(h, xpt_seen(m, xpt_tmp));
        }
        j = j + 1;
    }
    return h;
}

// The write set of an unflagged run on p shards of state k: each balance
// key once, with the state's final value; each ring and seen entry the
// state's value.
fn xpt_wscheck(k: u64, p: u64) -> u64 {
    let m = xpt_s(k);
    let stamp = wadd(wmul(xpt_get(XPT_N_BLOCKS), 8), k);
    let s = 0;
    while s < p && s < XY_PMAX fuel XY_PMAX {
        let base = xy_slice(s);
        let len = xy_ws_len(s);
        if len > XY_SLB - 64 {
            xpt_bad(20, p, s);
            return 0;
        }
        let off = 0;
        let g = 0;
        while off + 32 <= len && g < 1000000 fuel 1000000 {
            let e = base + off;
            let w0 = load64(e);
            let kind = XwKind(w0 & 255);
            xpt_inc(XPT_N_WS, 1);
            if kind == XwKind.Bal {
                let tok = (w0 >> 8) & 255;
                let idx = w0 >> 32;
                if tok >= XE_NTOK || idx >= XE_MAXA {
                    xpt_bad(21, p, s);
                    return 0;
                }
                let b = m + XE_COLB * tok + 16 * idx;
                if load64(b) != load64(e + 8) || load64(b + 8) != load64(e + 16) {
                    xpt_bad(22, p, idx);
                }
                if idx < XPT_MAXA {
                    let mk = 4 * idx + tok;
                    if mk < 2048 {
                        if xpt_wsmark[mk] == stamp {
                            xpt_bad(23, p, idx);
                        }
                        xpt_wsmark[mk] = stamp;
                    }
                }
                off = off + 32;
            } else if kind == XwKind.Coll || kind == XwKind.Ptr {
                if kind == XwKind.Ptr && load64(e + 8) != load64(m + XE_MISC + XM_PTR) {
                    xpt_bad(24, p, s);
                }
                off = off + 32;
            } else if kind == XwKind.Ring {
                let slot = w0 >> 32;
                if slot >= XE_RN || off + 64 > len {
                    xpt_bad(25, p, s);
                    return 0;
                }
                if xe_eq32(m + XE_RING + 32 * slot, e + 32) == 0 {
                    xpt_bad(26, p, slot);
                }
                off = off + 64;
            } else if kind == XwKind.Seen {
                if off + 64 > len {
                    xpt_bad(25, p, s);
                    return 0;
                }
                if xpt_seen(m, e + 32) != load64(e + 8) {
                    xpt_bad(27, p, s);
                }
                off = off + 64;
            } else {
                xpt_bad(28, p, kind);
                return 0;
            }
            g = g + 1;
        }
        s = s + 1;
    }
    return 0;
}

// The seen cells whose homes the generator uses: [0, 2^18 + 4096) and the
// last 64 cells below each range end it targets, with 4096 after.
@total fn xpt_win(i: u64) -> u64 {
    if i == 0 {
        return 0;
    }
    if i < 8 {
        return 1048576 * i - 64;
    }
    if i == 8 {
        return 2796203 - 64;
    }
    if i == 9 {
        return 5592406 - 64;
    }
    return 8388608 - 64;
}

@total fn xpt_wlen(i: u64) -> u64 {
    if i == 0 {
        return 262144 + 4096;
    }
    if i == 10 {
        return 64;
    }
    return 64 + 4096;
}

// Every live cell of the windows in state k is reachable by its hash
// (through its ring slot), and S holds the same hash with the same value;
// both have as many cells there.
fn xpt_seencheck(k: u64) -> u64 {
    let m = xpt_s(k);
    let ms = xpt_s(0);
    let nk = 0;
    let ns = 0;
    let wi = 0;
    while wi < 11 fuel 11 {
        let c0 = xpt_win(wi);
        let cn = xpt_wlen(wi);
        let c = 0;
        while c < cn && c < 266240 fuel 266240 {
            let ci = (c0 + c) & XE_SMASK;
            if xe_seen_slot(ms, ci) != 0 {
                ns = wadd(ns, 1);
            }
            let sl = xe_seen_slot(m, ci);
            if sl != 0 {
                nk = wadd(nk, 1);
                let pos = sl - 1;
                if pos >= XE_RN {
                    xpt_bad(30, k, ci);
                    return 0;
                }
                let hp = m + XE_RING + 32 * pos;
                if xe_seen_find(m, hp) != ci + 1 {
                    xpt_bad(32, k, ci);
                } else if xpt_seen(ms, hp) != xpt_seen(m, hp) {
                    xpt_bad(33, k, ci);
                }
            }
            c = c + 1;
        }
        wi = wi + 1;
    }
    if nk != ns {
        xpt_bad(34, k, nk);
    }
    xpt_inc(XPT_N_SEENCHK, nk);
    return 0;
}

// ---- one block ----

fn xpt_ser(k: u64, n: u64) -> u64 {
    xy_use(xpt_s(k));
    if n > XPT_MAXN {
        exit(XPT_HALT);
    }
    return xe_ser_block(xpt_slab(), XPT_MAXN, xpt_refs(), n, xpt_res(), 0, xpt_dgs);
}

// Drop the reference's flagged positions one at a time (the builder):
// the block's new length.
fn xpt_build(n0: u64) -> u64 {
    let n = n0;
    let it = 0;
    while n > 0 && it < XPT_MAXN fuel XPT_MAXN {
        let f = xpt_ref(n);
        if f == 0 {
            return n;
        }
        if f > XPT_MAXN {
            return n;
        }
        // the builder defers it: its ref leaves the block (the slab's
        // record stays where it is, at the end of the refs)
        let j = f - 1;
        let fr = xpt_ref_at(j);
        let g = 0;
        while j + 1 < n && j + 1 < XPT_MAXN && g < XPT_MAXN fuel XPT_MAXN {
            g = g + 1;
            xpt_ref_set(j, xpt_ref_at(j + 1));
            j = j + 1;
        }
        xpt_ref_set(n - 1, fr);
        n = n - 1;
        it = it + 1;
    }
    return n;
}

fn xpt_block(n: u64) -> u64 {
    if n == 0 || n > XPT_MAXN {
        return 0;
    }
    xpt_inc(XPT_N_BLOCKS, 1);
    xpt_inc(XPT_N_TXS, n);
    let f = xpt_ref(n);
    let m0 = xpt_s(0);
    let ptr = load64(m0 + XE_MISC + XM_PTR);
    let j = 0;
    while j < n && j < XPT_MAXN fuel XPT_MAXN {
        let rp = m0 + XE_RING + 32 * xpt_slot(j);
        let q = 0;
        while q < 4 fuel 4 {
            xpt_old[4 * j + q] = load64(rp + 8 * q);
            q = q + 1;
        }
        j = j + 1;
    }
    let dpre = xpt_digest(0, n, ptr);
    let k = 1;
    while k < XPT_NS fuel XPT_NS {
        let p = xpt_shards(k);
        let ws = 0;
        if (xpt_blk & 1) == 1 && (k == 2 || k == 4) {
            ws = 1;
        }
        xy_use(xpt_s(k));
        let fk = xy_par(xpt_slab(), XPT_MAXN, xpt_refs(), n, xpt_res(), ws, xpt_dg, p);
        xpt_save(k, n);
        if fk != f {
            xpt_bad(1, p, fk);
        }
        if fk != 0 {
            if xpt_digest(k, n, ptr) != dpre {
                xpt_bad(2, p, fk);
            }
        } else {
            let s = 0;
            while s < p && s < XY_PMAX fuel XY_PMAX {
                xpt_inc(XPT_N_DEFER, xy_hrd(s, XY_H_NDEF));
                s = s + 1;
            }
            if ws == 1 {
                xpt_wscheck(k, p);
            }
        }
        k = k + 1;
    }
    xpt_ser(0, n);
    xpt_save(0, n);
    let ds = xpt_digest(0, n, ptr);
    if f == 0 {
        xpt_inc(XPT_N_CLEAN, 1);
        if n >= 2 {
            xpt_inc(XPT_N_MULTI, 1);
        }
        xpt_inc(XPT_N_EVINS, xpt_nevins);
        if wadd(ptr, n) >= XE_RN {
            xpt_inc(XPT_N_WRAP, 1);
        }
        let jj = 0;
        while jj < n && jj < XPT_MAXN fuel XPT_MAXN {
            if (xpt_oget(0, jj, 0) & 255) != XeStat.Ok {
                xpt_bad(3, 0, jj);
            }
            if (xpt_old[4 * jj] | xpt_old[4 * jj + 1]) != 0 {
                xpt_inc(XPT_N_EVICT, 1);
            }
            jj = jj + 1;
        }
        let k2 = 1;
        while k2 < XPT_NS fuel XPT_NS {
            let j2 = 0;
            while j2 < n && j2 < XPT_MAXN fuel XPT_MAXN {
                if xpt_oget(k2, j2, 0) != xpt_oget(0, j2, 0) || xpt_oget(k2, j2, 1) != xpt_oget(0, j2, 1) {
                    xpt_bad(4, xpt_shards(k2), j2);
                }
                j2 = j2 + 1;
            }
            if xpt_digest(k2, n, ptr) != ds {
                xpt_bad(5, xpt_shards(k2), 0);
            }
            k2 = k2 + 1;
        }
        if xpt_dg[0] != xpt_dgs[0] || xpt_dg[1] != xpt_dgs[1] || xpt_dg[2] != xpt_dgs[2] {
            xpt_bad(6, 8, 0);
        }
    } else {
        xpt_inc(XPT_N_FLAGGED, 1);
        let fj = f - 1;
        if fj < XPT_MAXN {
            let w = xr0_why[fj];
            if w < 16 {
                xpt_fr[w] = wadd(xpt_fr[w], 1);
            }
        }
        // before the flag, phase A's outcome is the serial one
        let j3 = 0;
        while j3 < fj && j3 < XPT_MAXN fuel XPT_MAXN {
            if (xpt_oget(0, j3, 0) & 255) != XeStat.Ok {
                xpt_bad(7, 0, j3);
            }
            let k3 = 1;
            while k3 < XPT_NS fuel XPT_NS {
                if xpt_oget(k3, j3, 0) != xpt_oget(0, j3, 0) || xpt_oget(k3, j3, 1) != xpt_oget(0, j3, 1) {
                    xpt_bad(7, xpt_shards(k3), j3);
                }
                k3 = k3 + 1;
            }
            j3 = j3 + 1;
        }
        let j4 = 0;
        while j4 < n && j4 < XPT_MAXN fuel XPT_MAXN {
            if (xpt_oget(0, j4, 0) & 255) == XeStat.Revert {
                xpt_inc(XPT_N_REVERT, 1);
            }
            j4 = j4 + 1;
        }
        // the protocol: the flagged states run the block serially
        let k4 = 1;
        while k4 < XPT_NS fuel XPT_NS {
            xpt_ser(k4, n);
            if xpt_digest(k4, n, ptr) != ds {
                xpt_bad(8, xpt_shards(k4), 0);
            }
            k4 = k4 + 1;
        }
    }
    // its hashes still live in the next block, for replays
    let now0 = load64(m0 + XE_MISC + XM_NOW);
    let nr = 0;
    let jr = 0;
    while jr < n && jr < XPT_MAXN && nr < 64 fuel XPT_MAXN {
        let rr = xpt_r(jr);
        if load64(rr + XR_VB) > wadd(now0, 30) {
            xpt_rec4[4 * nr] = load64(rr + XR_REPLAY);
            xpt_rec4[4 * nr + 1] = load64(rr + XR_REPLAY + 8);
            xpt_rec4[4 * nr + 2] = load64(rr + XR_REPLAY + 16);
            xpt_rec4[4 * nr + 3] = load64(rr + XR_REPLAY + 24);
            nr = nr + 1;
        }
        jr = jr + 1;
    }
    xpt_nrec = nr;
    // the clock moves 30 seconds a block (a live hash blocks its slot for at most 10)
    let k5 = 0;
    while k5 < XPT_NS fuel XPT_NS {
        let mi = xpt_s(k5) + XE_MISC;
        store64(mi + XM_NOW, wadd(load64(mi + XM_NOW), 30));
        k5 = k5 + 1;
    }
    return 0;
}

fn xpt_summary(nb: u64, mut: u64) -> u64 {
    xpt_word(0);
    xpt_kv(1, nb);
    xpt_kv(2, mut);
    xpt_kv(4, xpt_mis);
    xpt_kv(5, xpt_get(XPT_N_FLAGGED));
    xpt_kv(6, xpt_get(XPT_N_CLEAN));
    xpt_kv(7, xpt_get(XPT_N_MULTI));
    xpt_kv(8, xpt_get(XPT_N_DEFER));
    xpt_kv(9, xpt_get(XPT_N_EVINS));
    xpt_kv(10, xpt_get(XPT_N_WRAP));
    xpt_kv(11, xpt_get(XPT_N_EVICT));
    xpt_kv(12, xpt_get(XPT_N_TXS));
    xpt_kv(13, xpt_get(XPT_N_WS));
    xpt_kv(14, xpt_get(XPT_N_SEENCHK));
    xpt_kv(15, xpt_get(XPT_N_REVERT));
    put('\n');
    put(' ');
    xpt_word(16);
    let f = 1;
    while f < 13 fuel 13 {
        put(' ');
        put_num(xpt_fr[f]);
        f = f + 1;
    }
    put(' ');
    put('/');
    let f2 = 1;
    while f2 < 13 fuel 13 {
        put(' ');
        put_num(xpt_fall[f2]);
        f2 = f2 + 1;
    }
    put('\n');
    flush();
    return 0;
}

// The cases the checks need, each at least once: 0 or the first missing.
fn xpt_coverage() -> u64 {
    if xpt_get(XPT_N_CLEAN) == 0 || xpt_get(XPT_N_MULTI) == 0 || xpt_get(XPT_N_FLAGGED) == 0 {
        return 1;
    }
    if xpt_get(XPT_N_DEFER) == 0 {
        return 2;
    }
    if xpt_get(XPT_N_EVINS) == 0 {
        return 3;
    }
    if xpt_get(XPT_N_WRAP) == 0 || xpt_get(XPT_N_EVICT) == 0 || xpt_get(XPT_N_WS) == 0 {
        return 4;
    }
    let f = 1;
    while f < 13 fuel 13 {
        if xpt_fr[f] == 0 {
            return 10 + f;
        }
        f = f + 1;
    }
    return 0;
}

fn main() -> u64 {
    let nb = xpt_arg(1, 400);
    let mut = xpt_arg(2, 0);
    let marg = xpt_arg(3, 1000000000);
    let k = 0;
    while k < XPT_NS fuel XPT_NS {
        let m = xo_map(XE_BYTES, 0);
        xpt_stp[k] = m;
        let mi = m + XE_MISC;
        store64(mi + XM_PTR, XPT_RING0);
        store64(mi + XM_NOW, XPT_NOW0);
        k = k + 1;
    }
    xpt_blkp = xo_map(XPT_MAXN * XR_SZ, XO_POP);
    xpt_refp = xo_map(XPT_MAXN * 4, XO_POP);
    xpt_resp = xo_map(XPT_MAXN * XE_RES, XO_POP);
    xpt_rng = 0x5eed1234;
    xy_k_mut = mut;
    if xy_open(xpt_s(1), 8, 20000) != 0 {
        return 3;
    }
    let done = 0;
    let chain = 0;
    while done < nb && chain < 1000000 fuel 1000000 {
        xpt_chain = chain;
        xpt_world();
        xpt_prefill();
        xy_k_mode = chain & 1;
        xy_k_nacct = xpt_na + 1;
        if marg != 1000000000 {
            xy_k_marg = marg;
        } else if chain % 3 == 0 {
            xy_k_marg = 0;
        } else if chain % 3 == 1 {
            xy_k_marg = 48;
        } else {
            xy_k_marg = 600000;
        }
        let b = 0;
        while b < XPT_PER && done < nb fuel XPT_PER {
            xpt_blk = done;
            let n = 1 + xpt_next() % 120;
            let nx = xpt_below(8);
            if nx == 0 {
                n = 1 + xpt_next() % XPT_MAXN;
            } else if nx < 3 {
                n = 1 + xpt_next() % 4;
            }
            xpt_perm();
            xpt_gen(n);
            if (b & 1) == 1 {
                n = xpt_build(n);
            }
            xpt_block(n);
            done = done + 1;
            b = b + 1;
        }
        let k2 = 1;
        while k2 < XPT_NS fuel XPT_NS {
            xpt_seencheck(k2);
            k2 = k2 + 1;
        }
        chain = chain + 1;
    }
    xy_close();
    xpt_summary(nb, mut);
    if xpt_mis != 0 {
        return 1;
    }
    let cv = xpt_coverage();
    if cv != 0 && nb >= 200 && mut == 0 {
        xpt_word(23);
        put_num(cv);
        put('\n');
        flush();
        return 2;
    }
    return 0;
}
