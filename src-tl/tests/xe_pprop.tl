// xe_pprop: the xe engine's parallel kernel (src-tl/xe/xe_par.tl,
// xe_par_block on a pool of P shards, src-tl/xe/xe_pool.tl) against its
// serial twin (xe_ser_block) and the sequential model (src-tl/xe/xe_ref.tl
// xr_seq_block) on src-tl/xe/xe_adv.tl's adversarial blocks, and its flags
// against the model's conservative check (xr_par_block): the claim of
// docs/engine/xe_parallel.md that a block xe_par_block accepts has exactly
// the sequential result.
//
// Chains of XK_PER blocks from seeds 0x7070000 + i; each block's committed
// model state is translated into the kernel's as tests/xe_ktr.tl's header
// says (half the blocks keep its kernel-only facts, half have none). The
// block's segment is its hot transactions in order (the builder's [parallel
// segment][serial segment] order), cut at the model's ring size so neither
// ring reuses a slot. For each P in 1, 2, 3, 4, 8 (one pool of 8; the
// ownership mode, idx % P or contiguous ranges, and the seen-op deferral
// margin vary by chain), on two fresh kernel states translated from the
// committed one:
//   P  xe_par_block runs the segment's records.
//   S  xe_ser_block runs the same records (split at the transactions the
//      kernel leaves to the generic path, XeStat.Slow, whose effects the model
//      supplies, as tests/xe_kprop does), checked transaction by
//      transaction against the model's xr_seq_tx run, and at the end
//      against that run's state (every balance, collected fees, the ring
//      window and pointer, every seen value and the live count), which
//      must equal xr_seq_block's (digest): the verifier's fallback.
//   accepted (0): every transaction XeStat.Ok in P with the status, gas and
//      fee S and the model give (the model's: valid, the call succeeded);
//      P's state equals the model's sequential result cell by cell; the
//      digest words equal S's out words' (results mix, gas, fees), and
//      P's status counts S's.
//   flagged (1 + j): P's state is the committed one, untouched; every
//      position before j has S's status, gas and fee in its out words.
//      Then the builder: defer position j (drop it from the segment) and
//      run again on P until it accepts; P's state then equals the model's
//      xr_seq_block of the re-formed segment, and each out word the
//      model's result.
//   flags   the kernel's first flag kf against the model's first flag mf
//      (xr_par_block with K = P): kf < mf is conservative (counted, with
//      the kernel's reasons); kf > mf, the kernel flagging fewer, must be
//      explained: the model's rules 2 and 3 subtract each earlier
//      transaction's precharge gas_limit * price from its sender's bound,
//      the kernel only what the transaction kept, its actual fee, since
//      the refund (precharge less actual) goes back to the sender in the
//      same transaction, before any later one (handler_ft.tl's fee post;
//      xr_seq_tx pays it unconditionally): the kernel's bound is still at
//      most the sequential balance, so the argument of xe_parallel.md
//      holds with it. A kf > mf the model's check does not pass with the
//      refunds added back is a mismatch (an unexplained, possibly unsound
//      acceptance).
//   P      every P gives the same first flag, the same digest words when
//      accepted, and the same builder outcome (deferrals, kept
//      transactions, digest).
//
//   xe_pprop [BLOCKS [MUT]]   BLOCKS 2000 by default; MUT a mutant of the
//       kernel (xe_par.tl xy_k_mut: 1 no recipient zero-balance rule, 2
//       inserts merged before evictions, 3 no sender zero-balance rule),
//       which must fail
//
// Prints counts per P (runs, accepted at once, flagged, the acceptance
// rate in permille, blocks the builder made acceptable, deferrals, the
// flag comparison), the model's and the kernel's flag reasons, coverage
// in accepted blocks (evictions, an eviction meeting a later insert of the
// same hash, a window across the ring's end, transactions per generator
// case); exits 1 on a mismatch (each printed with its seed, block, P,
// transaction, context: 1 accepted run, 2 flagged run, 3 serial fallback,
// 4 builder, 5 flag comparison), 2 when a case the test relies on never
// occurred (BLOCKS >= 2000).

const XP_SEED = 0x7070000;
const XP_SB = 1;                     // block slots: the segment
const XP_BB = 2;                     //   the builder's re-formed segment
const XP_D = 3;                      // model state: scratch (parallel model, builder, commit)
const XP_RS = 2;                     // result slot: scratch
const XP_RB = 131072;                // a segment's slab (XR_MN records, XR), refs and result cells, with room
const XP_REFO = 16384;               // XR_MN * XR_SZ: the refs (XR_MN u32: 0, 1, 2, ...)
const XP_RESO = 16640;               // + XR_MN * 4: the result cells (XR_MN)
const XP_NP = 8;                     // the pool's size
const XP_NK = 5;                     // shard counts tried: 1, 2, 3, 4, 8

// mismatch kinds beyond xe_ktr.tl's (BAL 7, RING 8, SEEN 9, CLOSE 10, XLATE 12)
const XP_M_CLASS = 1;                // serial: the status differs from the handler's
const XP_M_SLOW = 2;                 // serial: XeStat.Slow on a transaction in the kernel's shape
const XP_M_GAS = 3;
const XP_M_FEE = 4;
const XP_M_COLL = 5;                 // collected fees
const XP_M_PAR = 6;                  // accepted: an out word differs from S's or the model's
const XP_M_SEQ = 11;                 // the model's xr_seq_tx run differs from xr_seq_block
const XP_M_K1 = 13;                  // known (xe_kprop): no valid_before rejected before the fee check
const XP_M_K2 = 14;                  // known (xe_kprop): intrinsic gas checked before the expiry
const XP_M_DG = 15;                  // accepted: digest words or status counts
const XP_M_KDIFF = 16;               // a result differs between shard counts
const XP_M_PREFIX = 17;              // flagged: a position before the flag differs from S
const XP_M_BUILD = 18;               // the builder's accepted segment differs from the model's
const XP_M_FEWER = 19;               // the kernel flags fewer than the model, unexplained
const XP_M_N = 20;

// counters
const XP_N_BLK = 0;                  // blocks
const XP_N_SEG = 1;                  // blocks with a nonempty segment
const XP_N_TX = 2;                   // segment transactions (each P)
const XP_N_SLOW = 3;                 // serial XeStat.Slow: the model's effects copied
const XP_N_TOL = 4;                  // known deviations seen (tolerated)
const XP_N_EVA = 5;                  // evictions in accepted runs (at once or built)
const XP_N_EMI = 6;                  //   an eviction meeting a later insert of its hash
const XP_N_WRA = 7;                  //   runs whose window crosses 3,000,000
const XP_N_SEQ = 8;                  // serial runs checked against xr_seq_block
const XP_N_TRUNC = 9;                // segments cut at the ring size
const XP_N_K = 16;                   // + 8 k: runs, accepted, flagged, built, deferrals, emptied, kept, accepted txs
const XP_N_CMP = 56;                 // + 4 k: same, conservative, fewer explained, fewer unexplained
const XP_N_FEWR = 80;                // + model reason: the model's flag the kernel did not raise (11)
const XP_N_MR = 96;                  // + model reason: the model's first flag (11)
const XP_N_KR = 112;                 // + kernel reason: xe_par_block's flags (16)
const XP_N_CASE = 128;               // + case: segment transactions (14)
const XP_N_CACC = 144;               // + case: in accepted runs (14)
const XP_N_CBLD = 160;               // + case: in the builder's accepted runs (14)
const XP_N_MIS = 176;                // + kind: mismatches (20)
const XP_N_CTX = 200;                // + context: mismatches (6)
const XP_NC = 208;

var xp_c: [u64; 208];
var xp_lab: [u8; 1024] = "MISMATCH kind= ctx= P= seed=0x block= tx= id= case= xe_pprop blocks= segments= txs= cut_segments= synced_slow= mismatches= tolerated= runs= accepted= flagged= rate_permille= accepted_txs= built= deferrals= emptied= kept= same= conservative= fewer_explained= fewer_unexplained= model_first_flag: fewer_by_model_flag: kernel_flags: accepted_cover: evictions= evict_meets_insert= wrap_runs= seq_checks= cases: accepted: built: mismatch_kinds: mismatch_ctx: COVERAGE ";
const XP_LABN = 1024;

var xp_prn: u64;                     // mismatches printed
var xp_ctx: u64;                     // the comparison running (mismatch context)
var xp_kk: u64;                      // the shard count running
var xp_have: [u64; 2];               // per kernel state (P, S): xk_install's
var xp_paoff: [u64; 2];              //   record of what it installed last
var xp_pbase: [u64; 2];
var xp_prs: [u64; 2];
var xp_hs: [XeStat; 64];             // per segment position, the model's run: the handler's status
var xp_why: [u64; 64];               //   why the kernel's shape excludes it (xk_oos)
var xp_val: [u64; 64];               //   valid
var xp_mg: [u64; 64];                //   gas used
var xp_mf: [u64; 64];                //   fee charged
var xp_kf: [u64; 8];                 // the first P's answers: first flag, digest words,
var xp_kb: [u64; 8];                 //   builder (deferrals, kept, digest words)
var xp_dg: [u8; 64];                 // digest words
var xp_deb: [u64; 4];                // xp_explain's debits and refunds per token
var xp_ref: [u64; 4];

fn xp_inc(k: u64, v: u64) -> u64 {
    if k < XP_NC {
        xp_c[k] = wadd(xp_c[k], v);
    }
    return 0;
}

fn xp_get(k: u64) -> u64 {
    if k < XP_NC {
        return xp_c[k];
    }
    return 0;
}

// Word k of xp_lab.
fn xp_word(k: u64) -> u64 {
    let w = 0;
    let i = 0;
    while i < XP_LABN fuel XP_LABN {
        let ch = xp_lab[i];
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

fn xp_kv(k: u64, v: u64) -> u64 {
    put(' ');
    xp_word(k);
    put_num(v);
    return 0;
}

// Shard count number k.
fn xp_k(k: u64) -> u64 {
    if k < 4 {
        return k + 1;
    }
    return 8;
}

// A mismatch of kind at transaction j (XR_MN: the block); xe_ktr.tl's
// checks call it too. 1 when it counts.
fn xk_bad(kind: u64, j: u64, ws: u64, x: u64, y: u64) -> u64 {
    if kind == XP_M_K1 || kind == XP_M_K2 {
        xp_inc(XP_N_TOL, 1);
        xp_inc(XP_N_MIS + kind, 1);
        return 0;
    }
    xp_inc(XP_N_MIS + kind, 1);
    xp_inc(XP_N_CTX + xr_min(xp_ctx, 5), 1);
    if xp_prn >= 16 {
        return 1;
    }
    xp_prn = wadd(xp_prn, 1);
    xp_word(0);
    xp_kv(1, kind);
    xp_kv(2, xp_ctx);
    xp_kv(3, xp_kk);
    put(' ');
    xp_word(4);
    xk_hex(xk_seed);
    xp_kv(5, xk_blk);
    xp_kv(6, j);
    if j < XR_MN {
        xp_kv(7, xr_f(XP_SB, j, XF_ID));
        xp_kv(8, xr_f(XP_SB, j, XF_CASE));
    }
    put(' ');
    put_num(ws);
    put(' ');
    put_num(x);
    put(' ');
    put_num(y);
    put('\n');
    flush();
    return 1;
}

// ---- kernel states ----------------------------------------------------------------
// Kernel state k (0 P, 1 S) at m: the block's translation, clearing what
// its last install left (xk_install's record kept per state).
@span(m, XE_BYTES) fn xp_inst(m: u64, k: u64) -> u64 {
    let i = k & 1;
    xk_have = xp_have[i];
    xk_paoff = xp_paoff[i];
    xk_pbase = xp_pbase[i];
    xk_prs = xp_prs[i];
    let r = xk_install(m);
    xp_have[i] = xk_have;
    xp_paoff[i] = xk_paoff;
    xp_pbase[i] = xk_pbase;
    xp_prs[i] = xk_prs;
    return r;
}

// Collected fees of every model token against model state s: 0, or 1.
@span(m, XE_BYTES) fn xp_collcheck(m: u64, s: u64) -> u64 {
    let t = 0;
    while t < XR_MT fuel XR_MT {
        if xk_kcoll(m, t, 0) != xk_col(s, xr_cb, t) || xk_kcoll(m, t, 1) != 0 {
            return xk_bad(XP_M_COLL, XR_MN, 1, t, xk_kcoll(m, t, 0));
        }
        t = t + 1;
    }
    return 0;
}

// Kernel state m against model state s with marks slots marked since the
// block's start: balances, collected fees, ring window and pointer, seen
// values. 0, or 1 at the first mismatch.
@span(m, XE_BYTES) fn xp_stcheck(m: u64, s: u64, marks: u64) -> u64 {
    if xk_balcheck(m, s) != 0 {
        return 1;
    }
    if xp_collcheck(m, s) != 0 {
        return 1;
    }
    if xk_ringcheck(m, s, marks) != 0 {
        return 1;
    }
    return xk_seencheck(m, s);
}

// The kernel's status counts of m all zero: 1.
@span(m, XE_BYTES) fn xp_stat0(m: u64) -> u64 {
    let st = 0;
    while st < XE_NSTAT fuel XE_NSTAT {
        if xk_misc(m, XM_STAT + 8 * st) != 0 {
            return 0;
        }
        st = st + 1;
    }
    return 1;
}

// Records of block b (its first n transactions) at r (XR), position j's
// at slot j (ref j = j).
@span(r, XP_RB) fn xp_recs(r: u64, b: u64, n: u64) -> u64 {
    let j = 0;
    while j < n && j < XR_MN fuel XR_MN {
        xk_rec(r + XR_SZ * j, b, j);
        let a = r + XP_REFO + 4 * j;
        store8(a, j);
        store8(a + 1, 0);
        store8(a + 2, 0);
        store8(a + 3, 0);
        j = j + 1;
    }
    return 0;
}

// Position j's result cell.
@span(r, XP_RB) fn xp_w0(r: u64, j: u64) -> u64 {
    if j >= XR_MN {
        rt_fatal(XR_BAD);
        return 0;
    }
    return load64(r + XP_RESO + XE_RES * j);
}

// Position j's fee (xe_res_fee on state m).
@span(m, XE_BYTES, r, XP_RB) fn xp_w1(m: u64, r: u64, j: u64) -> u64 {
    if j >= XR_MN {
        rt_fatal(XR_BAD);
        return 0;
    }
    return xe_res_fee(m, r + XR_SZ * j, load64(r + XP_RESO + XE_RES * j));
}

fn xp_dgw(k: u64) -> u64 {
    let d = bufaddr(xp_dg);
    return load64(d + 8 * (k & 3));
}

// The digest words of the result cells at r (n positions; fees on state
// m), as xe_par_block's leader sums them, against the last run's (xp_dg):
// 1 equal.
@span(m, XE_BYTES, r, XP_RB) fn xp_dgeq(m: u64, r: u64, n: u64) -> u64 {
    let x = 0;
    let gas = 0;
    let fee = 0;
    let j = 0;
    while j < n && j < XR_MN fuel XR_MN {
        let w0 = xp_w0(r, j);
        let w1 = xp_w1(m, r, j);
        x = wadd(x, xy_rmix(j, w0));
        gas = wadd(gas, w0 >> 8);
        fee = wadd(fee, w1);
        j = j + 1;
    }
    return xp_dgw(0) == x && xp_dgw(1) == gas && xp_dgw(2) == fee;
}

// ---- the serial twin and the verifier's fallback -----------------------------
// The segment's records at r through xe_ser_block on state m (split at the
// transactions outside the kernel's shape, whose effects the model's run
// supplies when the kernel answers XeStat.Slow), the model's xr_seq_tx run in
// XK_S beside it; then compared transaction by transaction and at the
// end. Returns the model's marks.
@span(m, XE_BYTES, r, XP_RB) fn xp_serial(m: u64, r: u64, n: u64) -> u64 {
    let dg = bufaddr(xp_dg);
    xy_use(m);
    xr_copy(XK_S, XK_C);
    xr_res_begin(XK_R1, n);
    let marks = 0;
    let i0 = 0;
    let j = 0;
    while j < n && j < XR_MN fuel XR_MN {
        let p0 = xr_ptr_get(XK_S);
        xr_seq_tx(XK_S, XP_SB, j, XK_R1);
        let mk = 0;
        if xr_ptr_get(XK_S) != p0 {
            mk = 1;
            marks = wadd(marks, 1);
        }
        xp_hs[j] = xk_handler(XK_R1, j);
        xp_why[j] = xk_oos(XP_SB, XK_R1, j);
        let v = xr_res(XK_R1, j, 0);
        xp_val[j] = v;
        xp_mg[j] = xr_res(XK_R1, j, 2);
        xp_mf[j] = 0;
        if v == 1 {
            xp_mf[j] = xr_spend(xr_res(XK_R1, j, 2), xr_price(XP_SB, j));
        }
        if xp_why[j] != 0 {
            if j > i0 {
                xe_ser_block(r, XR_MN, r + XP_REFO + 4 * i0, j - i0, r + XP_RESO + XE_RES * i0, 0, dg);
            }
            xe_ser_block(r, XR_MN, r + XP_REFO + 4 * j, 1, r + XP_RESO + XE_RES * j, 0, dg);
            if (xp_w0(r, j) & 255) == XeStat.Slow {
                xp_inc(XP_N_SLOW, 1);
                xk_sync(m, XK_S, XP_SB, j, mk);
            }
            i0 = j + 1;
        }
        j = j + 1;
    }
    if n > i0 && i0 < XR_MN {
        xe_ser_block(r, XR_MN, r + XP_REFO + 4 * i0, n - i0, r + XP_RESO + XE_RES * i0, 0, dg);
    }
    xp_ctx = 3;
    j = 0;
    while j < n && j < XR_MN fuel XR_MN {
        let w0 = xp_w0(r, j);
        let ks = XeStat(w0 & 255);
        let kg = w0 >> 8;
        let kf = xp_w1(m, r, j);
        let hs = xp_hs[j];
        if ks == XeStat.Slow {
            if xp_why[j] == 0 {
                xk_bad(XP_M_SLOW, j, 0, 0, 0);
            }
        } else if ks != hs {
            let vb = xr_f(XP_SB, j, XF_VB);
            let gl = xr_f(XP_SB, j, XF_GL);
            if ks == XeStat.InvTime && hs == XeStat.InvFee && vb == 0 {
                xk_bad(XP_M_K1, j, 0, 0, 0);
            } else if ks == XeStat.InvGas && hs == XeStat.InvTime && gl < XR_INTR && vb != 0 && xr_now >= vb {
                xk_bad(XP_M_K2, j, 0, 0, 0);
            } else {
                xk_bad(XP_M_CLASS, j, 0, ks, hs);
            }
        } else if xp_val[j] == 1 {
            if kg != xp_mg[j] {
                xk_bad(XP_M_GAS, j, 0, kg, xp_mg[j]);
            }
            if kf != xp_mf[j] {
                xk_bad(XP_M_FEE, j, 0, kf, xp_mf[j]);
            }
        }
        j = j + 1;
    }
    xp_stcheck(m, XK_S, marks);
    xp_inc(XP_N_SEQ, 1);
    if xr_digest(XK_S, XK_R1) != xr_digest(XK_Q, XK_R2) {
        xk_bad(XP_M_SEQ, XR_MN, 1, n, 0);
    }
    return marks;
}

// ---- the flag comparison ----------------------------------------------------------
// The model's flag why at segment position j (its first) passes once each
// earlier transaction's refund goes back to its sender, as the kernel's
// bound has it: 1. Reads xr_par_block's phase A outputs.
fn xp_explain(j: u64, why: u64) -> u64 {
    let n = xr_pn;
    if j >= n || n > XR_MN {
        return 0;
    }
    let snd = xr_f(XP_SB, j, XF_SND);
    let rcp = xr_f(XP_SB, j, XF_RCP);
    let ftk = xr_f(XP_SB, j, XF_FTK) & 3;
    let ttk = xr_f(XP_SB, j, XF_TTK) & 3;
    let amt = xr_f(XP_SB, j, XF_AMT);
    let gl = xr_f(XP_SB, j, XF_GL);
    let t = 0;
    while t < 4 fuel 4 {
        xp_deb[t] = 0;
        xp_ref[t] = 0;
        t = t + 1;
    }
    if why == XrWhy.ZRcp {
        let c = xr_bal_get(XK_C, ttk, rcp);
        let net = 0;
        let i = 0;
        while i < n && i < XR_MN fuel XR_MN {
            if xr_f(XP_SB, i, XF_SND) == rcp && xr_agas[i] != 0 {
                if (xr_f(XP_SB, i, XF_FTK) & 3) == ttk {
                    net = xr_add(net, xr_aact[i]);
                }
                if xr_ast[i] == 1 && (xr_f(XP_SB, i, XF_TTK) & 3) == ttk {
                    net = xr_add(net, xr_f(XP_SB, i, XF_AMT));
                }
            }
            i = i + 1;
        }
        return c > net;
    }
    if why != XrWhy.Fee && why != XrWhy.Amt && why != XrWhy.ZSnd {
        return 0;
    }
    let i = 0;
    while i < j && i < XR_MN fuel XR_MN {
        if xr_f(XP_SB, i, XF_SND) == snd && xr_agas[i] != 0 {
            let fi = xr_f(XP_SB, i, XF_FTK) & 3;
            let ti = xr_f(XP_SB, i, XF_TTK) & 3;
            xp_deb[fi] = xr_add(xp_deb[fi], xr_acoll[i]);
            xp_ref[fi] = xr_add(xp_ref[fi], xr_sub(xr_acoll[i], xr_aact[i]));
            if xr_ast[i] == 1 {
                xp_deb[ti] = xr_add(xp_deb[ti], xr_f(XP_SB, i, XF_AMT));
            }
        }
        i = i + 1;
    }
    let bf = xr_add(xr_bal_get(XK_C, ftk, snd), xp_ref[ftk]);
    let bt = xr_add(xr_bal_get(XK_C, ttk, snd), xp_ref[ttk]);
    let df = xp_deb[ftk];
    let dt = xp_deb[ttk];
    if df > bf || dt > bt {
        return 0;
    }
    bf = bf - df;
    bt = bt - dt;
    let coll = xr_spend(gl, xr_price(XP_SB, j));
    if bf < xr_spend(gl, xr_f(XP_SB, j, XF_MAXF)) {
        return 0;
    }
    let cf = bt;
    if ftk == ttk {
        if bt < coll {
            return 0;
        }
        cf = bt - coll;
    }
    if cf < amt {
        return 0;
    }
    if amt != 0 {
        if cf == amt {
            return 0;
        }
        if snd != rcp && xr_bal_get(XK_C, ttk, rcp) == 0 {
            return 0;
        }
    }
    return 1;
}

// Coverage of an accepted run of block b (n transactions): each eviction
// (the committed ring's hash at the slot it marks), each eviction meeting
// a later position's insert of the same hash (rule (d) of
// xe_parallel.md), a window across the ring's end, and its cases into
// counters from base.
fn xp_cover(b: u64, n: u64, base: u64) -> u64 {
    let i = 0;
    while i < n && i < XR_MN fuel XR_MN {
        xp_inc(base + (xr_f(b, i, XF_CASE) & 15), 1);
        let old = xr_ring_get(XK_C, xk_mslot(i));
        if old != 0 {
            xp_inc(XP_N_EVA, 1);
            let q = i + 1;
            while q < n && q < XR_MN fuel XR_MN {
                if xr_f(b, q, XF_HASH) == old {
                    xp_inc(XP_N_EMI, 1);
                }
                q = q + 1;
            }
        }
        i = i + 1;
    }
    if n != 0 && wadd(xk_base, n) > XE_RN {
        xp_inc(XP_N_WRA, 1);
    }
    return 0;
}

// ---- one shard count ----------------------------------------------------------------
// The builder after a flag f (1 + position) on the segment: drop the
// flagged position, run again on P, until it accepts; then P against the
// model's xr_seq_block of the re-formed segment. Records at r.
@span(p, XE_BYTES, r, XP_RB) fn xp_build(p: u64, r: u64, f0: u64, k: u64) -> u64 {
    let dg = bufaddr(xp_dg);
    let n0 = xr_len(XP_SB);
    xr_setlen(XP_BB, 0);
    let j = 0;
    while j < n0 && j < XR_MN fuel XR_MN {
        xr_append(XP_BB, XP_SB, j);
        j = j + 1;
    }
    let f = f0;
    let nd = 0;
    let it = 0;
    while f != 0 && it <= XR_MN fuel 65 {
        it = it + 1;
        let m = xr_len(XP_BB);
        let q = 0;
        while q < m && q < XR_MN fuel XR_MN {
            xr_keep[q] = 1;
            if q + 1 == f {
                xr_keep[q] = 0;
            }
            q = q + 1;
        }
        xr_compact(XP_BB);
        nd = nd + 1;
        let n2 = xr_len(XP_BB);
        xp_recs(r, XP_BB, n2);
        xy_use(p);
        f = xy_par(r, XR_MN, r + XP_REFO, n2, r + XP_RESO, 0, dg, xp_kk);
        if f != 0 {
            xp_ctx = 2;
            if f > n2 {
                xk_bad(XP_M_BUILD, XR_MN, 1, f, n2);
                return 1;
            }
            xp_stcheck(p, XK_C, 0);
        }
    }
    if f != 0 {
        xk_bad(XP_M_BUILD, XR_MN, 2, f, 0);
        return 1;
    }
    let n2 = xr_len(XP_BB);
    let kb = 8 * (k & 7);
    xp_inc(XP_N_K + kb + 3, 1);
    xp_inc(XP_N_K + kb + 4, nd);
    xp_inc(XP_N_K + kb + 6, n2);
    if n2 == 0 {
        xp_inc(XP_N_K + kb + 5, 1);
    }
    xp_ctx = 4;
    xr_seq_block(XK_C, XP_D, XP_BB, XP_RS);
    let i = 0;
    while i < n2 && i < XR_MN fuel XR_MN {
        let w0 = xp_w0(r, i);
        let g = xr_res(XP_RS, i, 2);
        if (w0 & 255) != XeStat.Ok || xr_res(XP_RS, i, 0) != 1 || xr_res(XP_RS, i, 1) != 1 || (w0 >> 8) != g || xp_w1(p, r, i) != xr_spend(g, xr_price(XP_BB, i)) {
            xk_bad(XP_M_BUILD, i, 3, w0, g);
        }
        i = i + 1;
    }
    xp_cover(XP_BB, n2, XP_N_CBLD);
    if n2 != 0 && xp_dgeq(p, r, n2) == 0 {
        xk_bad(XP_M_BUILD, XR_MN, 4, xp_dgw(0), 0);
    }
    xp_stcheck(p, XP_D, n2);
    // the same outcome on every P
    let w = 0;
    if n2 != 0 {
        w = xp_dgw(0);
    }
    if k == 0 {
        xp_kb[0] = nd;
        xp_kb[1] = n2;
        xp_kb[2] = w;
    } else if xp_kb[0] != nd || xp_kb[1] != n2 || xp_kb[2] != w {
        xp_ctx = 4;
        xk_bad(XP_M_KDIFF, XR_MN, 2, nd, xp_kb[0]);
    }
    return 0;
}

// The segment (n transactions in block XP_SB, the model's sequential
// result in XK_Q) with the k-th shard count on states p and s, records at
// rp and rs.
@span(p, XE_BYTES, s, XE_BYTES, rp, XP_RB, rs, XP_RB) fn xp_run(p: u64, s: u64, rp: u64, rs: u64, n: u64, k: u64) -> u64 {
    let kk = xp_k(k);
    xp_kk = kk;
    let kb = 8 * (k & 7);
    let dg = bufaddr(xp_dg);
    xp_ctx = 0;
    if xp_inst(p, 0) != 0 || xp_inst(s, 1) != 0 {
        return 1;
    }
    xp_recs(rp, XP_SB, n);
    xp_recs(rs, XP_SB, n);
    xy_use(p);
    let f = xy_par(rp, XR_MN, rp + XP_REFO, n, rp + XP_RESO, 0, dg, kk);
    let d0 = xp_dgw(0);
    let d1 = xp_dgw(1);
    let d2 = xp_dgw(2);
    xp_inc(XP_N_K + kb, 1);
    xp_inc(XP_N_TX, n);
    // the model's conservative check with K = P
    xr_par_block(XK_C, XP_D, XP_SB, kk, XP_RS, XrMut.None);
    let mf = n;
    let j = 0;
    while j < n && j < XR_MN fuel XR_MN {
        if xr_pf[j] != 0 && mf == n {
            mf = j;
        }
        j = j + 1;
    }
    // S: the serial twin, the verifier's fallback
    let marks = xp_serial(s, rs, n);
    if f == 0 {
        xp_ctx = 1;
        xp_inc(XP_N_K + kb + 1, 1);
        xp_inc(XP_N_K + kb + 7, n);
        let i = 0;
        while i < n && i < XR_MN fuel XR_MN {
            let w0 = xp_w0(rp, i);
            let g = xr_res(XK_R2, i, 2);
            if w0 != xp_w0(rs, i) || xp_w1(p, rp, i) != xp_w1(s, rs, i) {
                xk_bad(XP_M_PAR, i, 1, w0, xp_w0(rs, i));
            } else if (w0 & 255) != XeStat.Ok || xr_res(XK_R2, i, 0) != 1 || xr_res(XK_R2, i, 1) != 1 || (w0 >> 8) != g || xp_w1(p, rp, i) != xr_spend(g, xr_price(XP_SB, i)) {
                xk_bad(XP_M_PAR, i, 2, w0, g);
            }
            i = i + 1;
        }
        xp_cover(XP_SB, n, XP_N_CACC);
        if marks != n {
            xk_bad(XP_M_PAR, XR_MN, 3, marks, n);
        }
        xp_stcheck(p, XK_S, n);
        if xp_dgeq(s, rs, n) == 0 {
            xk_bad(XP_M_DG, XR_MN, 1, d0, 0);
        }
        let st = 0;
        while st < XE_NSTAT fuel XE_NSTAT {
            if xk_misc(p, XM_STAT + 8 * st) != xk_misc(s, XM_STAT + 8 * st) {
                xk_bad(XP_M_DG, XR_MN, 2, st, xk_misc(p, XM_STAT + 8 * st));
            }
            st = st + 1;
        }
    } else {
        xp_ctx = 2;
        xp_inc(XP_N_K + kb + 2, 1);
        let fj = f - 1;
        if fj >= n {
            xk_bad(XP_M_PREFIX, XR_MN, 1, f, n);
        }
        xp_stcheck(p, XK_C, 0);
        if xp_stat0(p) == 0 {
            xk_bad(XP_M_DG, XR_MN, 3, 0, 0);
        }
        let i = 0;
        while i < fj && i < n && i < XR_MN fuel XR_MN {
            if xp_w0(rp, i) != xp_w0(rs, i) || xp_w1(p, rp, i) != xp_w1(s, rs, i) {
                xk_bad(XP_M_PREFIX, i, 2, xp_w0(rp, i), xp_w0(rs, i));
            }
            i = i + 1;
        }
        let r = 0;
        while r < XY_NF fuel XY_NF {
            xp_inc(XP_N_KR + r, xy_fr[r]);
            r = r + 1;
        }
        xp_build(p, rp, f, k);
    }
    // the flags against the model's
    xp_ctx = 5;
    let kf = n;
    if f != 0 {
        kf = f - 1;
    }
    if mf < n {
        xp_inc(XP_N_MR + xr_min(xr_pget(mf), 15), 1);
    }
    if kf == mf {
        xp_inc(XP_N_CMP + 4 * k, 1);
    } else if kf < mf {
        xp_inc(XP_N_CMP + 4 * k + 1, 1);
    } else {
        let why = xr_pget(mf);
        xp_inc(XP_N_FEWR + xr_min(why, 15), 1);
        if xp_explain(mf, why) == 1 {
            xp_inc(XP_N_CMP + 4 * k + 2, 1);
        } else {
            xp_inc(XP_N_CMP + 4 * k + 3, 1);
            xk_bad(XP_M_FEWER, mf, why, kf, n);
        }
    }
    // the same answers on every P
    if k == 0 {
        xp_kf[0] = f;
        xp_kf[1] = d0;
        xp_kf[2] = d1;
        xp_kf[3] = d2;
    } else if xp_kf[0] != f || (f == 0 && (xp_kf[1] != d0 || xp_kf[2] != d1 || xp_kf[3] != d2)) {
        xk_bad(XP_M_KDIFF, XR_MN, 1, f, xp_kf[0]);
    }
    return 0;
}

// ---- the block ------------------------------------------------------------------------
// One block (generated into XK_B on committed state XK_C): its segment on
// every shard count, then the model's run of the whole block committed.
@span(p, XE_BYTES, s, XE_BYTES, rp, XP_RB, rs, XP_RB) fn xp_block(p: u64, s: u64, rp: u64, rs: u64) -> u64 {
    xk_draw();
    if xk_below(2) == 0 {
        // no kernel-only facts: every token a plain fee token, no flags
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
    }
    let m = xr_len(XK_B);
    xr_setlen(XP_SB, 0);
    let cut = 0;
    let j = 0;
    while j < m && j < XR_MN fuel XR_MN {
        if xr_f(XK_B, j, XF_KIND) == XrKind.Hot {
            if xr_len(XP_SB) < xk_rs {
                xr_append(XP_SB, XK_B, j);
            } else {
                cut = 1;
            }
        }
        j = j + 1;
    }
    xp_inc(XP_N_TRUNC, cut);
    let n = xr_len(XP_SB);
    if n != 0 {
        xp_inc(XP_N_SEG, 1);
        j = 0;
        while j < n && j < XR_MN fuel XR_MN {
            xp_inc(XP_N_CASE + (xr_f(XP_SB, j, XF_CASE) & 15), 1);
            j = j + 1;
        }
        xr_seq_block(XK_C, XK_Q, XP_SB, XK_R2);
        let k = 0;
        while k < XP_NK fuel XP_NK {
            xp_run(p, s, rp, rs, n, k);
            k = k + 1;
        }
    }
    xr_seq_block(XK_C, XP_D, XK_B, XP_RS);
    xr_copy(XK_C, XP_D);
    return 0;
}

fn xp_mis() -> u64 {
    let n = 0;
    let k = 1;
    while k < XP_M_N fuel XP_M_N {
        if k != XP_M_K1 && k != XP_M_K2 {
            n = wadd(n, xp_get(XP_N_MIS + k));
        }
        k = k + 1;
    }
    return n;
}

fn xp_row(w: u64, base: u64, cnt: u64) -> u64 {
    xp_word(w);
    let i = 0;
    while i < cnt && i < 32 fuel 32 {
        put(' ');
        put_num(xp_get(base + i));
        i = i + 1;
    }
    put('\n');
    return 0;
}

fn xp_summary(nb: u64) -> u64 {
    xp_word(9);
    xp_kv(10, nb);
    xp_kv(11, xp_get(XP_N_SEG));
    xp_kv(12, xp_get(XP_N_TX));
    xp_kv(13, xp_get(XP_N_TRUNC));
    xp_kv(14, xp_get(XP_N_SLOW));
    xp_kv(15, xp_mis());
    xp_kv(16, xp_get(XP_N_TOL));
    put('\n');
    let k = 0;
    while k < XP_NK fuel XP_NK {
        let kb = XP_N_K + 8 * k;
        let runs = xp_get(kb);
        let acc = xp_get(kb + 1);
        let rate = 0;
        if runs != 0 {
            rate = wmul(acc, 1000) / runs;
        }
        xp_word(3);
        put_num(xp_k(k));
        xp_kv(17, runs);
        xp_kv(18, acc);
        xp_kv(19, xp_get(kb + 2));
        xp_kv(20, rate);
        xp_kv(21, xp_get(kb + 7));
        xp_kv(22, xp_get(kb + 3));
        xp_kv(23, xp_get(kb + 4));
        xp_kv(24, xp_get(kb + 5));
        xp_kv(25, xp_get(kb + 6));
        xp_kv(26, xp_get(XP_N_CMP + 4 * k));
        xp_kv(27, xp_get(XP_N_CMP + 4 * k + 1));
        xp_kv(28, xp_get(XP_N_CMP + 4 * k + 2));
        xp_kv(29, xp_get(XP_N_CMP + 4 * k + 3));
        put('\n');
        k = k + 1;
    }
    xp_row(30, XP_N_MR, XR_F_N);
    xp_row(31, XP_N_FEWR, XR_F_N);
    xp_row(32, XP_N_KR, XY_NF);
    xp_word(33);
    xp_kv(34, xp_get(XP_N_EVA));
    xp_kv(35, xp_get(XP_N_EMI));
    xp_kv(36, xp_get(XP_N_WRA));
    xp_kv(37, xp_get(XP_N_SEQ));
    put('\n');
    xp_row(38, XP_N_CASE, XA_NC);
    xp_row(39, XP_N_CACC, XA_NC);
    xp_row(40, XP_N_CBLD, XA_NC);
    xp_row(41, XP_N_MIS + 1, XP_M_N - 1);
    xp_row(42, XP_N_CTX, 6);
    flush();
    return 0;
}

// The cases the test needs, each seen at least once: 0, or the number of
// the first missing one.
fn xp_coverage() -> u64 {
    let k = 0;
    while k < XP_NK fuel XP_NK {
        let kb = XP_N_K + 8 * k;
        if xp_get(kb + 1) == 0 || xp_get(kb + 2) == 0 || xp_get(kb + 3) == 0 {
            return 1 + k;            // accepted, flagged and built runs on every P
        }
        if xp_get(XP_N_CMP + 4 * k + 1) == 0 {
            return 6 + k;            // conservative flags on every P
        }
        k = k + 1;
    }
    if xp_get(XP_N_EVA) == 0 || xp_get(XP_N_EMI) == 0 || xp_get(XP_N_WRA) == 0 || xp_get(XP_N_SLOW) == 0 {
        return 11;
    }
    // accepted runs (at once or built) hold each of the generator's cases
    // the kernel can run
    let c = 0;
    while c < XA_NC fuel XA_NC {
        if c != XaCase.Self && c != XaCase.Expired && c != XaCase.General && wadd(xp_get(XP_N_CACC + c), xp_get(XP_N_CBLD + c)) == 0 {
            return 20 + c;
        }
        c = c + 1;
    }
    return 0;
}

fn main() -> u64 {
    let nb = xk_arg(1, 2000);
    xy_k_mut = xk_arg(2, 0);
    xa_multi = 1;
    let p = xo_map(XE_BYTES, 0);
    let s = xo_map(XE_BYTES, 0);
    let rp = xo_map(XP_RB, 0);
    let rs = xo_map(XP_RB, 0);
    if xy_open(p, XP_NP, 20000) != 0 {
        return 3;
    }
    let done = 0;
    let chain = 0;
    while done < nb && chain < 100000000 fuel 100000000 {
        xk_seed = wadd(XP_SEED, chain);
        xa_world(xk_seed, XK_C);
        xk_chain(xk_seed);
        xy_k_mode = chain & 1;
        xy_k_nacct = XE_MAXA;
        if chain % 3 == 0 {
            xy_k_marg = 0;
        } else if chain % 3 == 1 {
            xy_k_marg = 48;
        } else {
            xy_k_marg = 600000;
        }
        let blk = 0;
        while blk < XK_PER && done < nb fuel XK_PER {
            xk_blk = blk;
            xa_env();
            xr_setlen(XK_B, 0);
            xa_block(XK_B);
            xp_block(p, s, rp, rs);
            xp_inc(XP_N_BLK, 1);
            done = done + 1;
            blk = blk + 1;
        }
        chain = chain + 1;
    }
    xy_close();
    xp_summary(nb);
    if xp_mis() != 0 {
        return 1;
    }
    let cv = xp_coverage();
    if cv != 0 && nb >= 2000 && xy_k_mut == 0 {
        xp_word(43);
        put(' ');
        put_num(cv);
        put('\n');
        flush();
        return 2;
    }
    return 0;
}

@kinds("a test or tool driver: compares its XP_ kinds as numbers");
