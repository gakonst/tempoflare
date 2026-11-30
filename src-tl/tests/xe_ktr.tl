// xe_ktr: the translation of the sequential model's state (src-tl/xe/xe_ref.tl,
// xe_adv.tl's blocks) into the xe kernel's state (src-tl/xe/xe_kern.tl), shared
// by tests/xe_kprop.tl (the serial kernel, transaction by transaction) and
// tests/xe_pprop.tl (the parallel kernel, src-tl/xe/xe_par.tl, block by block).
// Each test defines xk_bad (a mismatch: kind, transaction, which check, two
// values; 1 when it counts) and the XK_M_* kinds it reports beyond the ones
// here.
//
// A test runs chains of XK_PER blocks from its own seeds (xa_world, then
// xa_env and xa_block per block on the committed state, which then takes
// the model's result; xk_chain draws a chain's translation choices, xk_draw
// a block's). Before each block the model's committed world is translated
// into the kernel's state (xk_install, xk_rec):
//   accounts   model account a (and the fee manager, a = 64) -> kernel
//              index (a * 32771 + off) mod 2^21, off drawn per chain
//   tokens     a permutation of the 4 token ids, drawn per chain
//   balances   u64 -> the u128 cell's low word (high word 0)
//   prices     the model's units are 1e9 of the kernel's: the model rounds
//              gas * price / 1e3 up, the kernel gas * price' / 1e12 with
//              price' = price * 1e9, which is the same number exactly
//   time       the block's now -> XK_NOW; t -> XK_NOW + f(t - now), f the
//              identity at or below 0, d * (300 / window) up to the model's
//              window (2, 3, 6 or 12 s; all divide 300) and 300 + (d -
//              window) past it: every comparison either side makes
//              (valid_before <= now, valid_before - now > window, seen >
//              now) keeps its answer, and the map is one to one, so seen
//              values compare exactly; 0 stays 0
//   hashes     hash id h -> 32 bytes whose first word puts its seen cell
//              home at one of the 8 last or 8 first cells of the table (h
//              mod 16, so probe runs wrap the table's end) with a 42-bit
//              tag shared by every 128th id (h mod 128): tag collisions
//              that only the ring's full hash tells apart
//   ring       the model's ring of R slots (16 to 64) is the kernel's R
//              slots from its pointer on: model slot (p0 + k) mod R ->
//              kernel slot (base + k) mod 3,000,000, base the kernel's
//              pointer, drawn per block, half the time within R + 4 of
//              3,000,000 so the window and the pointer wrap there; every
//              live seen entry's hash is in the model's ring, so each
//              becomes a kernel cell pointing at its slot
//   fees       collected_fees[coinbase][t] -> the kernel's per-token
//              collected word; the fee manager's balance per token -> its
//              index's cells
//   records    an admitted decoded record (XR, src-tl/xe/xe_rec.tl) per
//              transaction: account indexes, token and fee columns (the
//              kernel's token ids), the hot flags and kind transfer
//   intrinsic  the model's static 35,000 goes in the record (its floor,
//              23,720, is below it: XR's intrinsic gas is the larger)
//   general    a sponsored or 2D-nonce transaction (XrKind.Spon, XrKind.TwoD) is
//              a record without the hot shape's flag (XR_F_HOT): the
//              kernel must answer XeStat.Slow
// and, drawn per block from the driver's own PRNG (the generator's stream
// is untouched), facts only the kernel has, which make transactions leave
// its shape: one validator token (only it XC_FEE; otherwise every token
// is, which is what the model assumes: it has no validator token and
// never routes through the AMM), a transfer token without XC_PLAIN, a
// recipient with a receive policy (XF_POLICY), an account with XF_SLOW.
// The state checks (xk_balcheck, xk_ringcheck, xk_seencheck,
// xk_closecheck) compare a kernel state with any model state.

const XK_PER = 20;                   // blocks per chain
const XK_C = 0;                      // model states: committed (xa_* reads state 0)
const XK_S = 1;                      //   the run, transaction by transaction
const XK_Q = 2;                      //   xr_seq_block's run of the same block
const XK_B = 0;                      // the block
const XK_R1 = 0;                     // result slots: the run
const XK_R2 = 1;                     //   xr_seq_block's
const XK_NOW = 1800000000;           // the kernel's now
const XK_PS = 1000000000;            // kernel price units per model unit
const XK_AM = 32771;                 // account index stride (odd: one to one mod 2^21)
const XK_FMA = 64;                   // the fee manager's number in the index map
const XK_SLO = 8388544;              // XE_SCAP - 64: this test's hashes' seen cells lie in
const XK_SHI = 512;                  // [XK_SLO, XE_SCAP) and [0, XK_SHI)

// mismatch kinds the translation and the state checks report (each test
// numbers the rest)
const XK_M_BAL = 7;                  // block end: a balance cell
const XK_M_RING = 8;                 // the ring window or pointer
const XK_M_SEEN = 9;                 // block end: a seen value or the live cell count
const XK_M_CLOSE = 10;               // xe_close's write set
const XK_M_XLATE = 12;               // a model state the translation cannot express

var xk_seed: u64;
var xk_blk: u64;
var xk_rng: u64;
var xk_aoff: u64;                    // the account index map's offset
var xk_paoff: u64;                   // the previous chain's
var xk_have: u64;                    // 1 once a block was installed
var xk_perm: [u64; 4];               // model token -> kernel token
var xk_iperm: [u64; 4];              // kernel token -> model token
var xk_salt: [u64; 4];
var xk_base: u64;                    // the kernel's pointer at the block's start
var xk_pbase: u64;                   // the previous block's
var xk_prs: u64;                     // the previous block's ring size
var xk_p0: u64;                      // the model's pointer at the block's start
var xk_rs: u64;                      // the model's ring size
var xk_marks: u64;                   // marks so far in the block
var xk_cfg: [u64; 4];                // per model token: XC_* bits
var xk_fl: [u64; 64];                // per model account: XF_* bits
var xk_recs: [u8; 256];              // XR_SZ: one record at a time
var xk_ref0: [u8; 64];               // its ref, 0 (the record is its slab's only one)
var xk_res: [u8; 64];                // its result cell
var xk_ws: [u8; 49152];              // XE_WSB
var xk_hb: [u8; 64];                 // a hash's 32 bytes

fn xk_hex(v: u64) -> u64 {
    let i = 0;
    while i < 16 fuel 16 {
        let d = (v >> (60 - 4 * i)) & 15;
        if d < 10 {
            put('0' + d);
        } else {
            put('a' + d - 10);
        }
        i = i + 1;
    }
    return 0;
}

// The decimal at argument i, or d when absent or not a number.
fn xk_arg(i: u64, d: u64) -> u64 {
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

fn xk_next() -> u64 {
    xk_rng = wadd(xk_rng, 0x9e3779b97f4a7c15);
    let z = xk_rng;
    z = wmul(z ^ (z >> 30), 0xbf58476d1ce4e5b9);
    z = wmul(z ^ (z >> 27), 0x94d049bb133111eb);
    return z ^ (z >> 31);
}

fn xk_below(n: u64) -> u64 {
    if n == 0 {
        return 0;
    }
    return xk_next() % n;
}

// ---- the translation -----------------------------------------------------------
// Model account a's kernel index under offset off.
fn xk_ix(a: u64, off: u64) -> u64 {
    return wadd(wmul(a, XK_AM), off) % XE_MAXA;
}

fn xk_tk(t: u64) -> u64 {
    return xk_perm[t & 3] & 3;
}

// The kernel's time for model time t in this block.
fn xk_t(t: u64) -> u64 {
    if t == 0 {
        return 0;
    }
    let w = xr_mexp;
    if w == 0 || w > 300 || 300 % w != 0 || xr_now > XK_NOW {
        rt_fatal(XR_BAD);
        return 0;
    }
    if t <= xr_now {
        return XK_NOW - (xr_now - t);
    }
    let d = t - xr_now;
    if d > XR_VMAX {
        rt_fatal(XR_BAD);
        return 0;
    }
    if d <= w {
        return XK_NOW + d * (300 / w);
    }
    return XK_NOW + 300 + (d - w);
}

// Hash id h's 32 bytes at p (all zero for 0).
@span(p, 32) fn xk_hash(p: u64, h: u64) -> u64 {
    if h == 0 {
        store64(p, 0);
        store64(p + 8, 0);
        store64(p + 16, 0);
        store64(p + 24, 0);
        return 0;
    }
    let home = (XE_SCAP - 8 + (h & 15)) & XE_SMASK;
    store64(p, (home << 22) | (((h >> 4) & 7) << 45) | ((wmul(h, 2654435761) ^ xk_salt[0]) & 4194303));
    store64(p + 8, (h & 65535) | ((xk_salt[1] & 0xffffffffffff) << 16));
    store64(p + 16, xk_salt[2]);
    store64(p + 24, h ^ xk_salt[3]);
    return 0;
}

// The kernel's balance cell word (hi 0 low, 1 high) of model account a in
// model token t.
@span(m, XE_BYTES) fn xk_kb(m: u64, t: u64, a: u64, hi: u64) -> u64 {
    let tok = xk_tk(t);
    let i = xk_ix(a, xk_aoff);
    if tok >= XE_NTOK || i >= XE_MAXA {
        rt_fatal(XR_BAD);
        return 0;
    }
    return load64(m + XE_COLB * tok + 16 * i + 8 * (hi & 1));
}

@span(m, XE_BYTES) fn xk_ksb(m: u64, t: u64, a: u64, v: u64) -> u64 {
    let tok = xk_tk(t);
    let i = xk_ix(a, xk_aoff);
    if tok >= XE_NTOK || i >= XE_MAXA {
        rt_fatal(XR_BAD);
        return 0;
    }
    store64(m + XE_COLB * tok + 16 * i, v);
    store64(m + XE_COLB * tok + 16 * i + 8, 0);
    return 0;
}

// Account a's cells (every token) and flags under offset off, zeroed.
@span(m, XE_BYTES) fn xk_kzero(m: u64, a: u64, off: u64) -> u64 {
    let i = xk_ix(a, off);
    if i >= XE_MAXA {
        rt_fatal(XR_BAD);
        return 0;
    }
    let tok = 0;
    while tok < XE_NTOK fuel XE_NTOK {
        store64(m + XE_COLB * tok + 16 * i, 0);
        store64(m + XE_COLB * tok + 16 * i + 8, 0);
        tok = tok + 1;
    }
    store8(m + XE_FLG + i, 0);
    return 0;
}

@span(m, XE_BYTES) fn xk_kflag(m: u64, a: u64, v: u64) -> u64 {
    let i = xk_ix(a, xk_aoff);
    if i >= XE_MAXA {
        rt_fatal(XR_BAD);
        return 0;
    }
    store8(m + XE_FLG + i, v & 255);
    return 0;
}

@span(m, XE_BYTES) fn xk_misc(m: u64, o: u64) -> u64 {
    if o > 1024 {
        rt_fatal(XR_BAD);
        return 0;
    }
    return load64(m + XE_MISC + o);
}

@span(m, XE_BYTES) fn xk_mset(m: u64, o: u64, v: u64) -> u64 {
    if o > 1024 {
        rt_fatal(XR_BAD);
        return 0;
    }
    store64(m + XE_MISC + o, v);
    return 0;
}

// The kernel's collected fees (low word; hi 1: high word) of model token t.
@span(m, XE_BYTES) fn xk_kcoll(m: u64, t: u64, hi: u64) -> u64 {
    return xk_misc(m, XM_COLL + 16 * xk_tk(t) + 8 * (hi & 1));
}

// collected_fees[c][t] of model state s.
fn xk_col(s: u64, c: u64, t: u64) -> u64 {
    if s >= XR_NS || c >= XR_MC || t >= XR_MT {
        rt_fatal(XR_BAD);
        return 0;
    }
    return xr_col[(s * XR_MC + c) * XR_MT + t];
}

// The model's ring slot k past its block-start pointer.
fn xk_mslot(k: u64) -> u64 {
    let rs = xk_rs;
    if rs == 0 {
        rt_fatal(XR_BAD);
        return 0;
    }
    return wadd(xk_p0, k) % rs;
}

// The kernel's ring slot k past its block-start pointer.
fn xk_slot(k: u64) -> u64 {
    return wadd(xk_base, k) % XE_RN;
}

// Kernel ring slot q holds hash id h: 1.
@span(m, XE_BYTES) fn xk_ring_is(m: u64, q: u64, h: u64) -> u64 {
    if q >= XE_RN {
        rt_fatal(XR_BAD);
        return 0;
    }
    let hb = bufaddr(xk_hb);
    xk_hash(hb, h);
    return xe_eq32(m + XE_RING + 32 * q, hb);
}

// Kernel ring slot q takes hash id h's bytes.
@span(m, XE_BYTES) fn xk_ring_put(m: u64, q: u64, h: u64) -> u64 {
    if q >= XE_RN {
        rt_fatal(XR_BAD);
        return 0;
    }
    xk_hash(m + XE_RING + 32 * q, h);
    return 0;
}

// The kernel's seen value of hash id h (0 absent).
@span(m, XE_BYTES) fn xk_kseen(m: u64, h: u64) -> u64 {
    let hb = bufaddr(xk_hb);
    xk_hash(hb, h);
    let c = xe_seen_find(m, hb);
    if c == 0 || c > XE_SCAP {
        return 0;
    }
    return xe_seen_exp(m, c - 1);
}

// Seen cells [lo, hi) zeroed (count 0) or the live ones counted (1).
@total @span(m, XE_BYTES) fn xk_cells(m: u64, lo: u64, hi: u64, count: u64) -> u64 {
    if hi > XE_SCAP || lo > hi {
        rt_fatal(XR_BAD);
        return 0;
    }
    let n = 0;
    let i = lo;
    while i < hi fuel XE_SCAP {
        let c = m + XE_SEEN + 8 * (i & XE_SMASK);
        if count == 1 {
            if load64(c) != 0 {
                n = wadd(n, 1);
            }
        } else {
            store64(c, 0);
        }
        i = i + 1;
    }
    return n;
}

// The block's kernel state from model state XK_C: the previous block's
// cells cleared, then balances, flags, the misc words, the ring window
// and its seen cells. 0, or 1 when the translation fails (a mismatch).
@span(m, XE_BYTES) fn xk_install(m: u64) -> u64 {
    if xk_have == 1 {
        let a = 0;
        while a <= XK_FMA fuel 65 {
            xk_kzero(m, a, xk_paoff);
            a = a + 1;
        }
        let k = 0;
        while k < xk_prs && k < XR_MR fuel XR_MR {
            xk_ring_put(m, wadd(xk_pbase, k) % XE_RN, 0);
            k = k + 1;
        }
    }
    xk_cells(m, XK_SLO, XE_SCAP, 0);
    xk_cells(m, 0, XK_SHI, 0);
    xk_have = 1;
    xk_paoff = xk_aoff;
    let a = 0;
    while a < XR_MA fuel XR_MA {
        let t = 0;
        while t < XR_MT fuel XR_MT {
            xk_ksb(m, t, a, xr_bal_get(XK_C, t, a));
            t = t + 1;
        }
        xk_kflag(m, a, xk_fl[a & 63]);
        a = a + 1;
    }
    let t = 0;
    while t < XR_MT fuel XR_MT {
        xk_ksb(m, t, XK_FMA, xr_fm_get(XK_C, t));
        t = t + 1;
    }
    xk_kflag(m, XK_FMA, XF_SLOW);
    // the misc words
    xk_mset(m, XM_PTR, xk_base);
    xk_mset(m, XM_NOW, XK_NOW);
    xk_mset(m, XM_BASEFEE, wmul(xr_bf, XK_PS));
    xk_mset(m, XM_GASLIM, xr_bgl);
    xk_mset(m, XM_FM, xk_ix(XK_FMA, xk_aoff));
    xk_mset(m, XM_PARTS, XP_FEE | XP_XFER | XP_NONCE);
    t = 0;
    while t < XR_MT fuel XR_MT {
        let kt = xk_tk(t);
        xk_mset(m, XM_CFG + 8 * kt, xk_cfg[t & 3]);
        xk_mset(m, XM_COLL + 16 * kt, xk_col(XK_C, xr_cb, t));
        xk_mset(m, XM_COLL + 16 * kt + 8, 0);
        t = t + 1;
    }
    let st = 0;
    while st < XE_NSTAT fuel XE_NSTAT {
        xk_mset(m, XM_STAT + 8 * st, 0);
        st = st + 1;
    }
    // the ring window and the seen cells of its hashes
    let rs = xk_rs;
    if rs == 0 || rs > XR_MR || xk_p0 >= rs {
        rt_fatal(XR_BAD);
        return 1;
    }
    let k = 0;
    while k < rs && k < XR_MR fuel XR_MR {
        let h = xr_ring_get(XK_C, xk_mslot(k));
        let q = xk_slot(k);
        xk_ring_put(m, q, h);
        if h != 0 && h < XR_MH && q < XE_RN {
            let sv = xr_seen_get(XK_C, h);
            if sv != 0 {
                xe_seen_put(m, m + XE_RING + 32 * q, q, xk_t(sv));
            }
        }
        k = k + 1;
    }
    xk_pbase = xk_base;
    xk_prs = rs;
    // every live seen entry's hash must be in the window
    let h = 1;
    while h < XR_MH fuel XR_MH {
        let sv = xr_seen_get(XK_C, h);
        if xk_kseen(m, h) != xk_t(sv) {
            return xk_bad(XK_M_XLATE, XR_MN, 1, h, sv);
        }
        h = h + 1;
    }
    return 0;
}

// Transaction j of block b as a kernel record (XR) at r.
@span(r, XR_SZ) fn xk_rec(r: u64, b: u64, j: u64) -> u64 {
    let kind = XrKind(xr_f(b, j, XF_KIND));
    let fl = XE_XF_WANT | (XR_K_TRANSFER << XR_K_SHIFT);
    if kind != XrKind.Hot {
        fl = fl & not(XR_F_HOT);     // sponsored or a 2D nonce: past the kernel's shape
    }
    let gl = xr_f(b, j, XF_GL);
    let maxf = xr_f(b, j, XF_MAXF);
    let prio = xr_f(b, j, XF_PRIO);
    if maxf >= XR_PMAX || prio >= XR_PMAX {
        rt_fatal(XR_BAD);
        return 0;
    }
    let w = 0;
    while w < 32 fuel 32 {
        store64(r + 8 * w, 0);
        w = w + 1;
    }
    xr_set_idx(r, xk_ix(xr_f(b, j, XF_SND), xk_aoff), xk_ix(xr_f(b, j, XF_RCP), xk_aoff));
    xr_set_colf(r, xk_tk(xr_f(b, j, XF_TTK)), xk_tk(xr_f(b, j, XF_FTK)), fl);
    store64(r + XR_AMT, xr_f(b, j, XF_AMT));
    store64(r + XR_GAS, gl);
    store64(r + XR_MAXFEE, maxf * XK_PS);
    store64(r + XR_PRIO, prio * XK_PS);
    store64(r + XR_VB, xk_t(xr_f(b, j, XF_VB)));
    xr_set_len(r, 0, XR_INTR);
    xk_hash(r + XR_REPLAY, xr_f(b, j, XF_HASH) & 1023);
    return 0;
}

// ---- one transaction ---------------------------------------------------------------
// The handler's outcome of the model's last xr_seq_tx (row j of XK_R1) as
// a kernel status.
fn xk_handler(r: u64, j: u64) -> XeStat {
    if xr_res(r, j, 0) == 1 {
        if xr_res(r, j, 1) == 1 {
            return XeStat.Ok;
        }
        return XeStat.Revert;
    }
    let inv = xr_res(r, j, 4);
    if inv == 1 {
        return XeStat.InvPrice;
    }
    if inv == 2 || inv == 10 {
        return XeStat.InvGas;
    }
    if inv == 4 || inv == 16 {
        return XeStat.InvTime;
    }
    if inv == 31 {
        return XeStat.InvFee;
    }
    if inv == 17 {
        if xr_last_mark == 4 {
            return XeStat.InvReplay;
        }
        if xr_last_mark == 6 {
            return XeStat.InvRing;
        }
        return XeStat.InvTime;          // the window
    }
    return XeStat.Slow;                  // a general transaction's own checks (12, 18)
}

// Why transaction j is outside the kernel's shape, as an XK_N_WHY
// reason (0: inside). Reads the model's last xr_seq_tx.
fn xk_oos(b: u64, r: u64, j: u64) -> u64 {
    let kind = XrKind(xr_f(b, j, XF_KIND));
    let snd = xr_f(b, j, XF_SND);
    let rcp = xr_f(b, j, XF_RCP);
    let ftk = xr_f(b, j, XF_FTK) & 3;
    let ttk = xr_f(b, j, XF_TTK) & 3;
    if kind != XrKind.Hot {
        return 1;
    }
    if snd == rcp {
        return 2;
    }
    if (xk_cfg[ftk] & XC_FEE) == 0 {
        return 3;
    }
    if (xk_fl[snd & 63] & (XF_SLOW | XF_WIDE)) != 0 {
        return 4;
    }
    if (xk_cfg[ttk] & XC_PLAIN) == 0 {
        return 5;
    }
    if xk_fl[rcp & 63] != 0 {
        return 6;
    }
    if xr_res(r, j, 0) == 1 {
        let rem = xr_sub(xr_f(b, j, XF_GL), XR_INTR);
        if xr_c_cw == 1 {
            return 7;                // a TIP-1060 credit step
        }
        if xr_c_st == 0 && xr_c_used == rem {
            return 8;                // out of gas
        }
        if rem < xr_add(xr_c_used, XE_MARGIN) {
            return 9;                // less than the lane's margin left
        }
    }
    return 0;
}

// The model's balance of account a (XK_FMA: the fee manager) in token t,
// state s, against the kernel's cell: 1 equal.
@span(m, XE_BYTES) fn xk_beq(m: u64, s: u64, t: u64, a: u64) -> u64 {
    if xk_kb(m, t, a, 1) != 0 {
        return 0;
    }
    if a == XK_FMA {
        return xk_kb(m, t, a, 0) == xr_fm_get(s, t);
    }
    return xk_kb(m, t, a, 0) == xr_bal_get(s, t, a);
}

// The generic path's stand-in after a XeStat.Slow: the model's effects of
// transaction j copied into the kernel's cells (balances, fee manager,
// collected fees; with marked its nonce mark, as hd_ftn_mark writes it).
@span(m, XE_BYTES) fn xk_sync(m: u64, s: u64, b: u64, j: u64, marked: u64) -> u64 {
    let snd = xr_f(b, j, XF_SND);
    let rcp = xr_f(b, j, XF_RCP);
    let pay = xr_f(b, j, XF_PAY);
    let t = 0;
    while t < XR_MT fuel XR_MT {
        xk_ksb(m, t, snd, xr_bal_get(s, t, snd));
        xk_ksb(m, t, rcp, xr_bal_get(s, t, rcp));
        xk_ksb(m, t, pay, xr_bal_get(s, t, pay));
        xk_ksb(m, t, XK_FMA, xr_fm_get(s, t));
        xk_mset(m, XM_COLL + 16 * xk_tk(t), xk_col(s, xr_cb, t));
        t = t + 1;
    }
    if marked == 0 {
        return 0;
    }
    let q = xk_misc(m, XM_PTR);
    if q >= XE_RN {
        rt_fatal(XR_BAD);
        return 0;
    }
    let ring = m + XE_RING + 32 * q;
    if xe_zero32(ring) == 0 {
        let oc = xe_seen_find(m, ring);
        if oc != 0 && oc <= XE_SCAP {
            xe_seen_del(m, oc - 1);
        }
    }
    xk_hash(ring, xr_f(b, j, XF_HASH) & 1023);
    xe_seen_put(m, ring, q, xk_t(xr_f(b, j, XF_VB)));
    let np = q + 1;
    if np >= XE_RN {
        np = 0;
    }
    xk_mset(m, XM_PTR, np);
    return 0;
}

// ---- the state checks ----------------------------------------------------------
// The kernel's balance cells of every model account and the fee manager
// against model state s: 0, or 1 at a mismatch that counts.
@span(m, XE_BYTES) fn xk_balcheck(m: u64, s: u64) -> u64 {
    let a = 0;
    while a < XR_MA fuel XR_MA {
        let t = 0;
        while t < XR_MT fuel XR_MT {
            if xk_beq(m, s, t, a) == 0 {
                return xk_bad(XK_M_BAL, XR_MN, 1, a, t);
            }
            t = t + 1;
        }
        a = a + 1;
    }
    let t = 0;
    while t < XR_MT fuel XR_MT {
        if xk_beq(m, s, t, XK_FMA) == 0 {
            return xk_bad(XK_M_BAL, XR_MN, 2, XK_FMA, t);
        }
        t = t + 1;
    }
    return 0;
}

// The kernel's ring window (the model's ring from its block-start pointer)
// against model state s, and the kernel's pointer marks slots past the
// block's start: 0, or 1 at a mismatch that counts.
@span(m, XE_BYTES) fn xk_ringcheck(m: u64, s: u64, marks: u64) -> u64 {
    let rs = xk_rs;
    let k = 0;
    while k < rs && k < XR_MR fuel XR_MR {
        let h = xr_ring_get(s, xk_mslot(k));
        if xk_ring_is(m, xk_slot(k), h) == 0 {
            return xk_bad(XK_M_RING, XR_MN, 2, k, h);
        }
        k = k + 1;
    }
    if xk_misc(m, XM_PTR) != xk_slot(marks) {
        return xk_bad(XK_M_RING, XR_MN, 3, xk_misc(m, XM_PTR), xk_slot(marks));
    }
    return 0;
}

// Every hash id's kernel seen value against model state s, and no other
// live cell: 0, or 1 at a mismatch that counts.
@span(m, XE_BYTES) fn xk_seencheck(m: u64, s: u64) -> u64 {
    let live = 0;
    let h = 1;
    while h < XR_MH fuel XR_MH {
        let sv = xr_seen_get(s, h);
        let kv = xk_kseen(m, h);
        if kv != xk_t(sv) {
            return xk_bad(XK_M_SEEN, XR_MN, 1, h, kv);
        }
        if sv != 0 {
            live = wadd(live, 1);
        }
        h = h + 1;
    }
    let kl = wadd(xk_cells(m, XK_SLO, XE_SCAP, 1), xk_cells(m, 0, XK_SHI, 1));
    if kl != live {
        return xk_bad(XK_M_SEEN, XR_MN, 2, live, kl);
    }
    return 0;
}

// xe_close's write set against model state s: per fee token the fee
// manager's balance and collected fees, then the pointer marks slots past
// the block's start. 0, or 1 at a mismatch that counts.
@span(m, XE_BYTES) fn xk_closecheck(m: u64, s: u64, marks: u64) -> u64 {
    let w = bufaddr(xk_ws);
    let cw = xe_close(m, w, 0);
    let o = 0;
    let kt = 0;
    while kt < XE_NTOK fuel XE_NTOK {
        let t = xk_iperm[kt] & 3;
        if (xk_cfg[t] & XC_FEE) != 0 {
            if o > 192 {
                rt_fatal(XR_BAD);
                return 1;
            }
            if load64(w + o) != (XwKind.Bal | (kt << 8) | (xk_ix(XK_FMA, xk_aoff) << 32)) || load64(w + o + 8) != xr_fm_get(s, t) || load64(w + o + 16) != 0 {
                return xk_bad(XK_M_CLOSE, XR_MN, 1, kt, load64(w + o + 8));
            }
            if load64(w + o + 32) != (XwKind.Coll | (kt << 8)) || load64(w + o + 40) != xk_col(s, xr_cb, t) || load64(w + o + 48) != 0 {
                return xk_bad(XK_M_CLOSE, XR_MN, 2, kt, load64(w + o + 40));
            }
            o = o + 64;
        }
        kt = kt + 1;
    }
    if o > 256 {
        rt_fatal(XR_BAD);
        return 1;
    }
    if cw != o + 32 || load64(w + o) != XwKind.Ptr || load64(w + o + 8) != xk_slot(marks) {
        return xk_bad(XK_M_CLOSE, XR_MN, 3, cw, o);
    }
    return 0;
}


// The block's kernel-only facts and its ring placement.
fn xk_draw() -> u64 {
    let t = 0;
    while t < XR_MT fuel XR_MT {
        xk_cfg[t] = XC_PLAIN | XC_FEE;
        t = t + 1;
    }
    let a = 0;
    while a < XR_MA fuel XR_MA {
        xk_fl[a] = 0;
        a = a + 1;
    }
    if xk_below(100) < 30 {
        // one validator token: the others' fees would route through the AMM
        let v = xk_below(xr_nt);
        t = 0;
        while t < XR_MT fuel XR_MT {
            if t != v {
                xk_cfg[t] = XC_PLAIN;
            }
            t = t + 1;
        }
    }
    if xk_below(100) < 20 {
        let u = xk_below(xr_nt) & 3;
        xk_cfg[u] = xk_cfg[u] & XC_FEE;
    }
    if xk_below(100) < 25 {
        xk_fl[xk_below(xr_na) & 63] = XF_POLICY;
    }
    if xk_below(100) < 15 {
        xk_fl[xk_below(xr_na) & 63] = XF_SLOW;
    }
    xk_rs = xr_rs;
    xk_p0 = xr_ptr_get(XK_C);
    if xk_below(2) == 0 {
        xk_base = XE_RN - 1 - xk_below(wadd(xk_rs, 4)) % 68;
    } else {
        xk_base = xk_below(XE_RN);
    }
    return 0;
}

// A chain's translation choices.
fn xk_chain(seed: u64) -> u64 {
    xk_rng = wmul(seed, 0x2545f4914f6cdd1d);
    xk_aoff = xk_below(XE_MAXA);
    let t = 0;
    while t < 4 fuel 4 {
        xk_perm[t] = t;
        xk_salt[t] = xk_next();
        t = t + 1;
    }
    t = 3;
    while t > 0 fuel 4 {
        let u = xk_below(t + 1) & 3;
        let x = xk_perm[t & 3];
        xk_perm[t & 3] = xk_perm[u];
        xk_perm[u] = x;
        t = t - 1;
    }
    t = 0;
    while t < 4 fuel 4 {
        xk_iperm[xk_perm[t] & 3] = t;
        t = t + 1;
    }
    return 0;
}
@halts("a test or tool: bad input or a failed check stops it");
