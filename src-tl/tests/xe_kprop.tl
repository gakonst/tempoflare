// xe_kprop: the xe engine's serial kernel (src-tl/xe/xe_kern.tl, xe_batch
// one record at a time) against the sequential model (src-tl/xe/xe_ref.tl
// xr_seq_tx, checked equal to xr_seq_block) on src-tl/xe/xe_adv.tl's
// adversarial blocks: two independent derivations of the TIP-20 transfer,
// its fee and the expiring nonce from node/handler.tl hd_aa and
// node/handler_ft.tl's lanes, compared transaction by transaction.
//
// Chains of XK_PER blocks from seeds 0x6b70000 + i, each block's committed
// model state translated into the kernel's as tests/xe_ktr.tl's header
// says.
//
// Per transaction: the kernel's status against the handler's outcome as
// the model computes it (valid: XeStat.Ok or XeStat.Revert by its status; invalid:
// by hd_inv, 1 XeStat.InvPrice, 2 and 10 XeStat.InvGas, 4 and 16 and the
// window's 17 XeStat.InvTime, 31 XeStat.InvFee, 17 for a live hash
// XeStat.InvReplay, 17 for a live ring slot XeStat.InvRing); with XeStat.Ok or
// XeStat.Revert its gas used and fee charged; its write set (the nonce entry:
// slot, expiry, hash, the evicted hash; each balance entry's token, index
// and value); and the cells it can touch (both accounts' and the fee
// manager's balances in every token, collected fees, the pointer, the ring
// slot and seen cell it marked). XeStat.Slow is right exactly when the
// transaction is outside the kernel's shape: general, a self-transfer, a
// fee token without XC_FEE or a sender with XF_SLOW, a transfer token
// without XC_PLAIN or a flagged recipient, or (valid in the model) a
// TIP-1060 credit step (a balance to or from 0), an out-of-gas, or less
// gas left than the call's plus the lane's margin (4,401); XeStat.Slow on any
// other transaction is a mismatch, and on a XeStat.Slow the model's effects
// are copied into the kernel's state (the generic path's stand-in). Per
// block: every balance cell, collected fees, the ring window, every hash
// id's seen value and the live cell count, the pointer, xe_close's write
// set, and the model's transaction-by-transaction run against
// xr_seq_block's digest of the same block.
//
// Skipped by construction: a block stops before the model's ring would
// reuse a slot (its (R + 1)th mark), since the kernel's ring of 3,000,000
// slots cannot; and at the first mismatch. The rest of the block is not
// run (both sides stop there) and the model's state so far is committed.
//
// Known kernel deviations (counted, not failures unless STRICT has their
// bit): bit 1, a transaction with no valid_before is rejected as
// XeStat.InvTime before the fee check, while hd_aa checks the fee first
// (handler.tl:2693) and valid_before == 0 after (inv 16, 2723), so with
// too little balance the handler's reason is 31; bit 2, a gas limit below
// intrinsic is rejected as XeStat.InvGas before now >= valid_before, while
// hd_aa raises inv 4 (2304) before inv 10 (2525).
//
//   xe_kprop [BLOCKS [STRICT [MULTI]]]   BLOCKS 2000 by default; STRICT a
//       mask of the known deviations to count as mismatches (0); MULTI 1
//       (the default) gives half the generator's invalid-field
//       transactions a second defect (xe_adv.tl xa_multi)
//
// Prints a count summary; exits 1 on a mismatch (each printed with its
// seed, block, transaction and the two answers), 3 when the only ones are
// known deviations STRICT counts, 2 when a case the test relies on never
// occurred (BLOCKS >= 2000).


// mismatch kinds
const XK_M_CLASS = 1;                // the status differs from the handler's
const XK_M_SLOW = 2;                 // XeStat.Slow on a transaction in the kernel's shape
const XK_M_GAS = 3;
const XK_M_FEE = 4;
const XK_M_CELL = 5;                 // a cell the transaction can touch
const XK_M_WS = 6;                   // the write set
const XK_M_SEQ = 11;                 // the run differs from xr_seq_block
const XK_M_K1 = 13;                  // known: no valid_before rejected before the fee check
const XK_M_K2 = 14;                  // known: intrinsic gas checked before the expiry
const XK_M_N = 15;

// counters
const XK_N_BLK = 0;                  // blocks
const XK_N_TX = 1;                   // transactions compared
const XK_N_TRR = 2;                  // blocks stopped before a ring slot's reuse
const XK_N_TRT = 3;                  // transactions those stops left out
const XK_N_SYNC = 4;                 // XeStat.Slow: the model's effects copied
const XK_N_EVK = 5;                  // kernel evictions (write sets with the evicted hash)
const XK_N_WRAP = 6;                 // blocks whose pointer crossed 3,000,000
const XK_N_ACC = 7;                  // transactions the kernel ran (not XeStat.Slow, valid)
const XK_N_SEQ = 8;                  // blocks checked against xr_seq_block
const XK_N_TOL = 9;                  // known deviations seen (tolerated)
const XK_N_KST = 10;                 // + status: the kernel's statuses (9)
const XK_N_WHY = 20;                 // + reason: why XeStat.Slow was right (10)
const XK_N_CASE = 32;                // + case: transactions per generator case (14)
const XK_N_CRUN = 48;                // + case: of them the kernel ran (not XeStat.Slow)
const XK_N_MIS = 64;                 // + kind: mismatches (15)
const XK_NC = 80;

var xk_c: [u64; 80];
var xk_lab: [u8; 768] = "xe_kprop blocks= strict= multi= txs= kernel_ran= synced_slow= mismatches= tolerated= statuses: ok= revert= inv_price= inv_gas= inv_time= inv_fee= inv_replay= inv_ring= slow= slow_why: general= self= fee_token= sender_flag= xfer_token= recipient_flag= credit= oog= margin= ring: evictions= wrap_blocks= stops= stopped_txs= seq_block_checks= cases: ran: mismatch_kinds: MISMATCH kind= seed=0x block= tx= id= case= handler= kernel= gas_m= gas_k= fee_m= fee_k= COVERAGE ";
const XK_LABN = 768;

var xk_prn: u64;                     // mismatches printed
var xk_strict: u64;
var xk_et: [u64; 4];                 // a write set's expected balance entries: token
var xk_ea: [u64; 4];                 //   and account

fn xk_inc(k: u64, v: u64) -> u64 {
    if k < XK_NC {
        xk_c[k] = wadd(xk_c[k], v);
    }
    return 0;
}

fn xk_get(k: u64) -> u64 {
    if k < XK_NC {
        return xk_c[k];
    }
    return 0;
}

// Word k of xk_lab.
fn xk_word(k: u64) -> u64 {
    let w = 0;
    let i = 0;
    while i < XK_LABN fuel XK_LABN {
        let ch = xk_lab[i];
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

// " word=value" (the word ends in '=').
fn xk_kv(k: u64, v: u64) -> u64 {
    put(' ');
    xk_word(k);
    put_num(v);
    return 0;
}

// ---- mismatches ------------------------------------------------------------------
var xk_dh: u64;                      // the last transaction's handler status
var xk_dk: u64;                      //   and the kernel's
var xk_dgm: u64;                     //   gas and fee, model and kernel
var xk_dgk: u64;
var xk_dfm: u64;
var xk_dfk: u64;

// A mismatch of kind at transaction j (XR_MN: the block); ws, x and y say
// which check and what the two sides gave. 1 when it counts (a known
// deviation outside STRICT is tolerated: 0).
fn xk_bad(kind: u64, j: u64, ws: u64, x: u64, y: u64) -> u64 {
    let counts = 1;
    if (kind == XK_M_K1 && (xk_strict & 1) == 0) || (kind == XK_M_K2 && (xk_strict & 2) == 0) {
        counts = 0;
        xk_inc(XK_N_TOL, 1);
    }
    xk_inc(XK_N_MIS + kind, 1);
    if counts == 0 || xk_prn >= 12 {
        return counts;
    }
    xk_prn = wadd(xk_prn, 1);
    xk_word(38);
    xk_kv(39, kind);
    put(' ');
    xk_word(40);
    xk_hex(xk_seed);
    xk_kv(41, xk_blk);
    xk_kv(42, j);
    if j < XR_MN {
        xk_kv(43, xr_f(XK_B, j, XF_ID));
        xk_kv(44, xr_f(XK_B, j, XF_CASE));
        xk_kv(45, xk_dh);
        xk_kv(46, xk_dk);
        xk_kv(47, xk_dgm);
        xk_kv(48, xk_dgk);
        xk_kv(49, xk_dfm);
        xk_kv(50, xk_dfk);
    }
    put(' ');
    put_num(ws);
    put(' ');
    put_num(x);
    put(' ');
    put_num(y);
    put('\n');
    flush();
    return counts;
}

// The cells transaction j can touch, model state XK_S against the kernel:
// 0, or which differs (1 balances, 2 collected fees, 3 pointer, 4 ring
// slot, 5 seen) with xk_cx the account or token.
var xk_cx: u64;

@span(m, XE_BYTES) fn xk_touched(m: u64, j: u64, marked: u64) -> u64 {
    let snd = xr_f(XK_B, j, XF_SND);
    let rcp = xr_f(XK_B, j, XF_RCP);
    let pay = xr_f(XK_B, j, XF_PAY);
    let t = 0;
    while t < XR_MT fuel XR_MT {
        if xk_beq(m, XK_S, t, snd) == 0 {
            xk_cx = snd;
            return 1;
        }
        if xk_beq(m, XK_S, t, rcp) == 0 {
            xk_cx = rcp;
            return 1;
        }
        if xk_beq(m, XK_S, t, pay) == 0 {
            xk_cx = pay;
            return 1;
        }
        if xk_beq(m, XK_S, t, XK_FMA) == 0 {
            xk_cx = XK_FMA;
            return 1;
        }
        if xk_kcoll(m, t, 0) != xk_col(XK_S, xr_cb, t) || xk_kcoll(m, t, 1) != 0 {
            xk_cx = t;
            return 2;
        }
        t = t + 1;
    }
    if xk_misc(m, XM_PTR) != xk_slot(xk_marks) || xr_ptr_get(XK_S) != xk_mslot(xk_marks) {
        return 3;
    }
    if marked == 1 {
        let h = xr_f(XK_B, j, XF_HASH);
        if xk_ring_is(m, xk_slot(wsub(xk_marks, 1)), h) == 0 {
            return 4;
        }
        if xk_kseen(m, h) != xk_t(xr_seen_get(XK_S, h)) {
            return 5;
        }
    }
    return 0;
}

// The kernel's write set for transaction j (status st, wo bytes), which
// marked kernel slot q evicting model hash old: 0 when it is exactly the
// nonce entry and the balance entries the outcome writes, with the
// model's values; else which part differs.
@span(m, XE_BYTES) fn xk_wscheck(m: u64, j: u64, st: u64, wo: u64, q: u64, old: u64) -> u64 {
    let w = bufaddr(xk_ws);
    let h = xr_f(XK_B, j, XF_HASH);
    let snd = xr_f(XK_B, j, XF_SND);
    let rcp = xr_f(XK_B, j, XF_RCP);
    let ftk = xr_f(XK_B, j, XF_FTK);
    let ttk = xr_f(XK_B, j, XF_TTK);
    let ev = 0;
    if old != 0 {
        ev = 1;
    }
    if q >= XE_RN || load64(w) != (XwKind.Nonce | (ev << 8) | (q << 32)) || load64(w + 8) != xk_t(xr_f(XK_B, j, XF_VB)) {
        return 1;
    }
    let hb = bufaddr(xk_hb);
    xk_hash(hb, h & 1023);
    if xe_eq32(w + 32, hb) == 0 {
        return 2;
    }
    let o = 64;
    if ev == 1 {
        xk_hash(hb, old & 1023);
        if xe_eq32(w + 64, hb) == 0 {
            return 3;
        }
        o = 96;
    }
    // the balance entries: (token, account) in the kernel's order
    let n = 0;
    if st == XeStat.Ok {
        if ftk != ttk {
            xk_et[0] = ttk;
            xk_ea[0] = snd;
            n = 1;
        }
        xk_et[n & 3] = ttk;
        xk_ea[n & 3] = rcp;
        n = n + 1;
    }
    xk_et[n & 3] = ftk;
    xk_ea[n & 3] = snd;
    n = n + 1;
    if wo != o + 32 * n {
        return 4;
    }
    let i = 0;
    while i < n && i < 3 fuel 3 {
        let e = w + o + 32 * i;
        let a = xk_ea[i];
        let t = xk_et[i];
        if load64(e) != (XwKind.Bal | (xk_tk(t) << 8) | (xk_ix(a, xk_aoff) << 32)) {
            return 5;
        }
        if load64(e + 8) != xr_bal_get(XK_S, t, a) || load64(e + 16) != 0 || load64(e + 24) != 0 {
            return 6;
        }
        i = i + 1;
    }
    return 0;
}

// Transaction j through the kernel and the model, compared: 0, or 1 at a
// mismatch that counts (the block stops there).
@span(m, XE_BYTES) fn xk_tx(m: u64, j: u64) -> u64 {
    let r = bufaddr(xk_recs);
    xk_rec(r, XK_B, j);
    let w = bufaddr(xk_ws);
    let q = xk_misc(m, XM_PTR);
    let old = xr_ring_get(XK_S, xk_mslot(xk_marks));
    let c = bufaddr(xk_res);
    store64(c, 255);
    let wo = xe_batch(m, r, 1, bufaddr(xk_ref0), 1, 0, 1, c, w, 0);
    let ks = XeStat(load64(c) & 255);
    let kg = load64(c) >> 8;
    let kf = xe_res_fee(m, r, load64(c));
    let p0 = xr_ptr_get(XK_S);
    xr_seq_tx(XK_S, XK_B, j, XK_R1);
    let marked = 0;
    if xr_ptr_get(XK_S) != p0 {
        marked = 1;
        xk_marks = wadd(xk_marks, 1);
    }
    let cs = xr_f(XK_B, j, XF_CASE) & 15;
    xk_inc(XK_N_TX, 1);
    xk_inc(XK_N_CASE + cs, 1);
    xk_inc(XK_N_KST + xr_min(ks, 9), 1);
    let hs = xk_handler(XK_R1, j);
    let valid = xr_res(XK_R1, j, 0);
    let mg = xr_res(XK_R1, j, 2);
    let mf = 0;
    if valid == 1 {
        mf = xr_spend(mg, xr_price(XK_B, j));
    }
    xk_dh = hs;
    xk_dk = ks;
    xk_dgm = mg;
    xk_dgk = kg;
    xk_dfm = mf;
    xk_dfk = kf;
    if ks == XeStat.Slow {
        let why = xk_oos(XK_B, XK_R1, j);
        if wo != 0 {
            return xk_bad(XK_M_WS, j, 7, wo, 0);
        }
        if why == 0 {
            return xk_bad(XK_M_SLOW, j, 0, 0, 0);
        }
        xk_inc(XK_N_WHY + why, 1);
        xk_inc(XK_N_SYNC, 1);
        xk_sync(m, XK_S, XK_B, j, marked);
    } else {
        xk_inc(XK_N_CRUN + cs, 1);
        if ks != hs {
            let vb = xr_f(XK_B, j, XF_VB);
            let gl = xr_f(XK_B, j, XF_GL);
            if ks == XeStat.InvTime && hs == XeStat.InvFee && vb == 0 {
                return xk_bad(XK_M_K1, j, 0, 0, 0);
            }
            if ks == XeStat.InvGas && hs == XeStat.InvTime && gl < XR_INTR && vb != 0 && xr_now >= vb {
                return xk_bad(XK_M_K2, j, 0, 0, 0);
            }
            return xk_bad(XK_M_CLASS, j, 0, 0, 0);
        }
        if valid == 1 {
            xk_inc(XK_N_ACC, 1);
            if kg != mg {
                return xk_bad(XK_M_GAS, j, 0, 0, 0);
            }
            if kf != mf {
                return xk_bad(XK_M_FEE, j, 0, 0, 0);
            }
            if marked == 0 {
                return xk_bad(XK_M_RING, j, 1, q, marked);
            }
            if old != 0 {
                xk_inc(XK_N_EVK, 1);
            }
            let wk = xk_wscheck(m, j, ks, wo, q, old);
            if wk != 0 {
                return xk_bad(XK_M_WS, j, wk, wo, old);
            }
        } else if wo != 0 || marked == 1 {
            return xk_bad(XK_M_WS, j, 8, wo, marked);
        }
    }
    let tc = xk_touched(m, j, marked);
    if tc != 0 {
        return xk_bad(XK_M_CELL, j, tc, xk_cx, 0);
    }
    return 0;
}

// The kernel's state against model state XK_S at the block's end: 0, or
// 1 at a mismatch that counts.
@span(m, XE_BYTES) fn xk_endcheck(m: u64) -> u64 {
    let c = xk_balcheck(m, XK_S);
    if c != 0 {
        return c;
    }
    c = xk_ringcheck(m, XK_S, xk_marks);
    if c != 0 {
        return c;
    }
    if wadd(xk_base, xk_marks) >= XE_RN {
        xk_inc(XK_N_WRAP, 1);
    }
    c = xk_seencheck(m, XK_S);
    if c != 0 {
        return c;
    }
    return xk_closecheck(m, XK_S, xk_marks);
}

// One block (generated into XK_B on committed state XK_C): 0, or 1 when a
// mismatch counts.
@span(m, XE_BYTES) fn xk_block(m: u64) -> u64 {
    xk_draw();
    if xk_install(m) != 0 {
        return 1;
    }
    let n = xr_len(XK_B);
    xr_copy(XK_S, XK_C);
    xr_res_begin(XK_R1, n);
    xk_marks = 0;
    let bad = 0;
    let np = n;                      // transactions run
    let j = 0;
    while j < n && j < XR_MN fuel XR_MN {
        if np == n {
            if xk_marks >= xk_rs {
                // the model's ring would reuse a slot, the kernel's cannot
                xk_inc(XK_N_TRR, 1);
                xk_inc(XK_N_TRT, wsub(n, j));
                np = j;
            } else if xk_tx(m, j) != 0 {
                bad = 1;
                np = j + 1;
            }
        }
        j = j + 1;
    }
    if bad == 0 && xk_endcheck(m) != 0 {
        bad = 1;
    }
    // the transactions run, against xr_seq_block on the same prefix
    xr_setlen(XK_B, np);
    xr_seq_block(XK_C, XK_Q, XK_B, XK_R2);
    xr_rn[XK_R1] = xr_len(XK_B);
    xk_inc(XK_N_SEQ, 1);
    if xr_digest(XK_S, XK_R1) != xr_digest(XK_Q, XK_R2) {
        xk_bad(XK_M_SEQ, XR_MN, 1, np, 0);
        bad = 1;
    }
    xr_copy(XK_C, XK_S);
    return bad;
}

// Mismatches that count.
fn xk_mis() -> u64 {
    let n = 0;
    let k = 1;
    while k < XK_M_N fuel XK_M_N {
        let v = xk_get(XK_N_MIS + k);
        if (k == XK_M_K1 && (xk_strict & 1) == 0) || (k == XK_M_K2 && (xk_strict & 2) == 0) {
            v = 0;
        }
        n = wadd(n, v);
        k = k + 1;
    }
    return n;
}

fn xk_summary(nb: u64, multi: u64) -> u64 {
    xk_word(0);
    xk_kv(1, nb);
    xk_kv(2, xk_strict);
    xk_kv(3, multi);
    xk_kv(4, xk_get(XK_N_TX));
    xk_kv(5, xk_get(XK_N_ACC));
    xk_kv(6, xk_get(XK_N_SYNC));
    xk_kv(7, xk_mis());
    xk_kv(8, xk_get(XK_N_TOL));
    put('\n');
    xk_word(9);
    let s = 0;
    while s < XE_NSTAT fuel XE_NSTAT {
        xk_kv(10 + s, xk_get(XK_N_KST + s));
        s = s + 1;
    }
    put('\n');
    xk_word(19);
    let y = 1;
    while y < 10 fuel 10 {
        xk_kv(19 + y, xk_get(XK_N_WHY + y));
        y = y + 1;
    }
    put('\n');
    xk_word(29);
    xk_kv(30, xk_get(XK_N_EVK));
    xk_kv(31, xk_get(XK_N_WRAP));
    xk_kv(32, xk_get(XK_N_TRR));
    xk_kv(33, xk_get(XK_N_TRT));
    xk_kv(34, xk_get(XK_N_SEQ));
    put('\n');
    xk_word(35);
    let c = 0;
    while c < XA_NC fuel XA_NC {
        put(' ');
        put_num(xk_get(XK_N_CASE + c));
        c = c + 1;
    }
    put('\n');
    xk_word(36);
    c = 0;
    while c < XA_NC fuel XA_NC {
        put(' ');
        put_num(xk_get(XK_N_CRUN + c));
        c = c + 1;
    }
    put('\n');
    xk_word(37);
    let k = 1;
    while k < XK_M_N fuel XK_M_N {
        put(' ');
        put_num(xk_get(XK_N_MIS + k));
        k = k + 1;
    }
    put('\n');
    flush();
    return 0;
}

// The cases the comparison needs, each seen at least once: 0, or the
// number of the first missing one.
fn xk_coverage() -> u64 {
    let s = 0;
    while s < XE_NSTAT fuel XE_NSTAT {
        if xk_get(XK_N_KST + s) == 0 {
            return 1 + s;            // every kernel status
        }
        s = s + 1;
    }
    let y = 1;
    while y < 10 fuel 10 {
        if xk_get(XK_N_WHY + y) == 0 {
            return 10 + y;           // every reason for XeStat.Slow
        }
        y = y + 1;
    }
    if xk_get(XK_N_EVK) == 0 || xk_get(XK_N_WRAP) == 0 || xk_get(XK_N_TRR) == 0 {
        return 21;
    }
    return 0;
}

fn main() -> u64 {
    let nb = xk_arg(1, 2000);
    xk_strict = xk_arg(2, 0);
    let multi = xk_arg(3, 1);
    xa_multi = 0;
    if multi == 1 {
        xa_multi = 1;
    }
    let m = xo_map(XE_BYTES, 0);
    let done = 0;
    let chain = 0;
    while done < nb && chain < 100000000 fuel 100000000 {
        xk_seed = wadd(0x6b70000, chain);
        xa_world(xk_seed, XK_C);
        xk_chain(xk_seed);
        let blk = 0;
        while blk < XK_PER && done < nb fuel XK_PER {
            xk_blk = blk;
            xa_env();
            xr_setlen(XK_B, 0);
            xa_block(XK_B);
            xk_block(m);
            xk_inc(XK_N_BLK, 1);
            done = done + 1;
            blk = blk + 1;
        }
        chain = chain + 1;
    }
    xk_summary(nb, multi);
    let mis = xk_mis();
    if mis != 0 {
        let known = 0;
        if (xk_strict & 1) != 0 {
            known = wadd(known, xk_get(XK_N_MIS + XK_M_K1));
        }
        if (xk_strict & 2) != 0 {
            known = wadd(known, xk_get(XK_N_MIS + XK_M_K2));
        }
        if mis == known {
            return 3;                // only the known deviations STRICT asked for
        }
        return 1;
    }
    let cv = xk_coverage();
    if cv != 0 && nb >= 2000 {
        xk_word(51);
        put(' ');
        put_num(cv);
        put('\n');
        flush();
        return 2;
    }
    return 0;
}
@kinds("a test or tool driver: compares its XK_ kinds as numbers");
