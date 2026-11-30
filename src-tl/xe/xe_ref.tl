// xe_ref.tl: reference models of one block of TIP-20 transfers for the xe
// engine's parallel execution claim (tests/xe_prop.tl drives them):
//
//  - xr_seq_block: sequential execution in block order, each transaction
//    valid or invalid with its effects, as node/handler.tl hd_aa and the
//    fast lanes of node/handler_ft.tl run it (fee check, expiring nonce,
//    fee precharge, the transfer call with its gas, refund and fee
//    accumulation), over abstract state: balances[token][account], the fee
//    manager's balance per token, collected fees per coinbase and token,
//    the storage credit counter per token (TIP-1060), the expiring nonce
//    seen map, ring and ring pointer, and one 2D nonce per account.
//  - xr_par_block: the two-phase parallel algorithm with K shards (account
//    a belongs to shard a % K): K passes over the block that share only the
//    committed state, each running its senders' hot transactions in block
//    order against the committed balance less its own earlier debits, then
//    a merge that checks what no shard can see alone and applies the
//    credits, fees, nonce writes and receipts as commutative deltas; the
//    serial segment (transactions outside the hot shape) then runs in
//    order on the merged state. Any transaction the conservative checks
//    cannot prove identical to its sequential run is flagged.
//  - xr_build and xr_verify: the builder defers flagged transactions and
//    re-forms the block; the verifier falls back to xr_seq_block.
//  - xr_digest: FNV-1a over every state cell and per-transaction result.
//  - footprinted general ops (the last section): TIP-20 mint, burn and
//    setSupplyCap, the channel reserve's open, zone portal deposits and
//    withdrawals, vault deposits and redemptions, run sequentially by
//    xr_seq_tx, and xr_fp_block, the footprint scheduler, which admits the
//    ops whose generated footprint commutes with the rest of the parallel
//    segment (tests/xe_fprop.tl).
//
// Values are u64 well below 2^62 (xr_add checks every sum). Nothing here
// hashes: a replay hash is a small integer id (0: an empty ring slot).

@deterministic;

const XR_BAD = 71;                   // rt_fatal: a model invariant broke
const XR_VMAX = 1152921504606846976; // 2^60: no balance, fee or gas reaches it

// Capacities. A run uses accounts below xr_na, tokens below xr_nt, hash
// ids below XR_MH and a ring of xr_rs slots (at most XR_MR).
const XR_NS = 4;                     // state slots
const XR_MA = 64;                    // accounts
const XR_MT = 4;                     // tokens
const XR_MH = 1024;                  // replay hash ids
const XR_MR = 64;                    // ring slots
const XR_MC = 2;                     // coinbases
const XR_NB = 4;                     // block slots
const XR_MN = 64;                    // transactions in a block
const XR_NF = 16;                    // fields of a transaction
const XR_NR = 3;                     // result slots
const XR_MK = 8;                     // shards
const XR_TA = 256;                   // XR_MT * XR_MA
const XR_CT = 8;                     // XR_MC * XR_MT
const XR_NX = 1024;                  // xr_x cells per state slot

// Transaction kinds. XrKind.Hot is the hot shape (an expiring nonce, the payer
// is the sender, one transfer(to, amount) into a TIP-20). The others are
// general and run serially: XrKind.Spon is sponsored (fee payer != sender) on
// an expiring nonce, XrKind.TwoD a 2D nonce paid by the sender.
// XrKind.Mint and after are the general tier's TIP-20, channel, zone and
// vault calls (listed before xf_cells below). XK_N is one past the last.
enum XrKind {
    Hot = 1,
    Spon,
    TwoD,
    Mint,
    Burn,
    SetCap,
    Open,
    ZDep,
    ZWd,
    Role,
    VDep,
    VWd,
}

// Fields of a transaction.
const XF_KIND = 0;
const XF_SND = 1;
const XF_RCP = 2;
const XF_PAY = 3;                    // fee payer (the sender unless XrKind.Spon)
const XF_FTK = 4;                    // fee token
const XF_TTK = 5;                    // the transfer's token
const XF_AMT = 6;
const XF_GL = 7;                     // gas limit
const XF_MAXF = 8;                   // max fee per gas
const XF_PRIO = 9;                   // priority fee per gas
const XF_HASH = 10;                  // replay hash id (expiring nonce)
const XF_VB = 11;                    // valid_before
const XF_NONCE = 12;                 // XrKind.TwoD: the nonce it carries
const XF_DEF = 13;                   // times the builder deferred it
const XF_ID = 14;                    // the generator's serial number
const XF_CASE = 15;                  // the generator's case

// Gas (the T12+ table of exec/gas.tl with Tempo's T7 overlays; the call's
// steps as node/handler_ft.tl hd_ftt_call counts them).
const XR_WARM = 100;
const XR_COLD = 2100;                // cold SLOAD, total
const XR_SET = 5100;                 // 0 -> x on a clean slot (T7: 100 + 5000)
const XR_RESET = 2900;               // x -> y on a clean slot
const XR_SET_RF = 5000;              // 0 -> x -> 0 restore refund (T7)
const XR_CREDIT = 245000;            // TIP-1060 STORAGE_CREDIT_VALUE
const XR_LOG = 1756;                 // LOG3 of 32 bytes: 375 + 3 * 375 + 8 * 32
const XR_INTR = 35000;               // intrinsic gas of every shape here (static)
const XR_FLOOR = 23720;              // EIP-7623 floor (static, below XR_INTR)
const XR_SCALE = 1000;               // gas * price / XR_SCALE, rounded up: token units
const XR_PMAX = 4294967296;          // gas limits and prices stay below it

// Reasons a transaction is flagged by the parallel model (xr_pf).
enum XrWhy {
    Static = 1, // invalid on its own fields (price, gas, window)
    Seen, // committed seen[hash] is live
    Old, // committed ring slot's old entry is live
    Fee, // fee check: max fee above committed - own debits
    Amt, // amount above committed - own debits
    ZSnd, // sender's transfer balance may reach 0
    ZRcp, // recipient's transfer balance may be 0
    Dup, // the same hash earlier in the segment
    Evict, // evicts a hash the segment inserted earlier
    Wrap, // the segment wraps the ring
    // the general tier's footprint scheduler's reasons (xf_conf, xf_par_gen):
    GStat, // invalid on its own fields or nonce
    GFee, // fee check above committed - own debits
    GExact, // an exact cell another position touches
    GOrder, // an order cell another position touches
    GReadW, // reads a cell another position writes
    GWin, // a window the conservative bound does not prove
    GZero, // a balance it credits may be 0
    GUnk, // no known footprint
}
const XR_F_N = 11;

// Mutants of the parallel model (tests/xe_prop.run: each must fail).
enum XrMut {
    None, // no mutant
    Credits, // the debit bound counts the block's credits
    NoZero, // no zero-balance rule
    Nonce, // no in-segment nonce conflict rule
    Order, // merge inserts before evictions
}

// ---- the block environment and the run's parameters -----------------------
var xr_now: u64;                     // block timestamp
var xr_bf: u64;                      // base fee
var xr_cb: u64;                      // coinbase, below XR_MC
var xr_bgl: u64;                     // block gas limit
var xr_rs: u64;                      // ring size, 1..XR_MR
var xr_mexp: u64;                    // max expiry seconds (300 from T11)
var xr_na: u64;                      // accounts in use, 1..XR_MA
var xr_nt: u64;                      // tokens in use, 1..XR_MT

// ---- statistics (sequential runs) ------------------------------------------
var xr_s_evict: u64;
var xr_s_mint: u64;
var xr_s_burn: u64;
var xr_s_oog: u64;
var xr_s_rev: u64;
var xr_s_live: u64;                  // ring slot full (old entry not expired)
var xr_merr: u64;                    // debits past a balance (mutants only)

// ---- small arithmetic -------------------------------------------------------
fn xr_add(a: u64, b: u64) -> u64 {
    if b > XR_VMAX || a > XR_VMAX - b {
        rt_fatal(XR_BAD);
        return 0;
    }
    return a + b;
}

fn xr_sub(a: u64, b: u64) -> u64 {
    if b > a {
        rt_fatal(XR_BAD);
        return 0;
    }
    return a - b;
}

fn xr_min(a: u64, b: u64) -> u64 {
    if a < b {
        return a;
    }
    return b;
}

// gas * price / XR_SCALE rounded up (node/handler.tl hd_spend).
fn xr_spend(g: u64, p: u64) -> u64 {
    if g >= XR_PMAX || p >= XR_PMAX {
        rt_fatal(XR_BAD);
        return 0;
    }
    return (g * p + XR_SCALE - 1) / XR_SCALE;
}

fn xr_mix(h: u64, v: u64) -> u64 {
    return wmul(h ^ v, 1099511628211);
}

// One bloom bit for a log (token, from, to).
fn xr_bit(t: u64, a: u64, b: u64) -> u64 {
    let h = xr_mix(xr_mix(xr_mix(14695981039346656037, t), a), b);
    return 1 << ((h ^ (h >> 29)) & 63);
}

// ---- state ------------------------------------------------------------------
var xr_bal: [u64; 1024];             // [slot][token][account]
var xr_fm: [u64; 16];                // [slot][token]: the fee manager's balance
var xr_col: [u64; 32];               // [slot][coinbase][token]: collected_fees
var xr_cred: [u64; 16];              // [slot][token]: TIP-1060 credits of the token
var xr_seen: [u64; 4096];            // [slot][hash]: expiring_nonce_seen (valid_before)
var xr_ring: [u64; 256];             // [slot][position]: expiring_nonce_ring
var xr_ptr: [u64; 4];                // [slot]: expiring_nonce_ring_ptr
var xr_n2d: [u64; 256];              // [slot][account]: the 2D nonce
var xr_x: [u64; 4096];               // [slot][XO_* cell]: the general ops' cells (last section)
var xr_xon: u64;                     // 1: xr_copy and xr_clear carry xr_x (tests/xe_fprop.tl)

fn xr_bal_get(s: u64, t: u64, a: u64) -> u64 {
    if s >= XR_NS || t >= XR_MT || a >= XR_MA {
        rt_fatal(XR_BAD);
        return 0;
    }
    return xr_bal[(s * XR_MT + t) * XR_MA + a];
}

fn xr_bal_set(s: u64, t: u64, a: u64, v: u64) -> u64 {
    if s >= XR_NS || t >= XR_MT || a >= XR_MA {
        rt_fatal(XR_BAD);
        return 0;
    }
    xr_bal[(s * XR_MT + t) * XR_MA + a] = v;
    return 0;
}

fn xr_fm_get(s: u64, t: u64) -> u64 {
    if s >= XR_NS || t >= XR_MT {
        rt_fatal(XR_BAD);
        return 0;
    }
    return xr_fm[s * XR_MT + t];
}

fn xr_fm_set(s: u64, t: u64, v: u64) -> u64 {
    if s >= XR_NS || t >= XR_MT {
        rt_fatal(XR_BAD);
        return 0;
    }
    xr_fm[s * XR_MT + t] = v;
    return 0;
}

fn xr_col_add(s: u64, c: u64, t: u64, v: u64) -> u64 {
    if s >= XR_NS || c >= XR_MC || t >= XR_MT {
        rt_fatal(XR_BAD);
        return 0;
    }
    let i = (s * XR_MC + c) * XR_MT + t;
    xr_col[i] = xr_add(xr_col[i], v);
    return 0;
}

fn xr_cred_get(s: u64, t: u64) -> u64 {
    if s >= XR_NS || t >= XR_MT {
        rt_fatal(XR_BAD);
        return 0;
    }
    return xr_cred[s * XR_MT + t];
}

fn xr_cred_set(s: u64, t: u64, v: u64) -> u64 {
    if s >= XR_NS || t >= XR_MT {
        rt_fatal(XR_BAD);
        return 0;
    }
    xr_cred[s * XR_MT + t] = v;
    return 0;
}

fn xr_seen_get(s: u64, h: u64) -> u64 {
    if s >= XR_NS || h >= XR_MH {
        rt_fatal(XR_BAD);
        return 0;
    }
    return xr_seen[s * XR_MH + h];
}

fn xr_seen_set(s: u64, h: u64, v: u64) -> u64 {
    if s >= XR_NS || h >= XR_MH {
        rt_fatal(XR_BAD);
        return 0;
    }
    xr_seen[s * XR_MH + h] = v;
    return 0;
}

fn xr_ring_get(s: u64, p: u64) -> u64 {
    if s >= XR_NS || p >= XR_MR {
        rt_fatal(XR_BAD);
        return 0;
    }
    return xr_ring[s * XR_MR + p];
}

fn xr_ring_set(s: u64, p: u64, h: u64) -> u64 {
    if s >= XR_NS || p >= XR_MR {
        rt_fatal(XR_BAD);
        return 0;
    }
    xr_ring[s * XR_MR + p] = h;
    return 0;
}

fn xr_ptr_get(s: u64) -> u64 {
    if s >= XR_NS {
        rt_fatal(XR_BAD);
        return 0;
    }
    return xr_ptr[s];
}

fn xr_ptr_set(s: u64, p: u64) -> u64 {
    if s >= XR_NS {
        rt_fatal(XR_BAD);
        return 0;
    }
    xr_ptr[s] = p;
    return 0;
}

fn xr_n2d_get(s: u64, a: u64) -> u64 {
    if s >= XR_NS || a >= XR_MA {
        rt_fatal(XR_BAD);
        return 0;
    }
    return xr_n2d[s * XR_MA + a];
}

fn xr_n2d_set(s: u64, a: u64, v: u64) -> u64 {
    if s >= XR_NS || a >= XR_MA {
        rt_fatal(XR_BAD);
        return 0;
    }
    xr_n2d[s * XR_MA + a] = v;
    return 0;
}

// State slot d becomes a copy of slot s.
fn xr_copy(d: u64, s: u64) -> u64 {
    if d >= XR_NS || s >= XR_NS {
        rt_fatal(XR_BAD);
        return 0;
    }
    let i = 0;
    while i < XR_TA fuel XR_TA {
        xr_bal[d * XR_TA + i] = xr_bal[s * XR_TA + i];
        i = i + 1;
    }
    i = 0;
    while i < XR_MT fuel XR_MT {
        xr_fm[d * XR_MT + i] = xr_fm[s * XR_MT + i];
        xr_cred[d * XR_MT + i] = xr_cred[s * XR_MT + i];
        i = i + 1;
    }
    i = 0;
    while i < XR_CT fuel XR_CT {
        xr_col[d * XR_CT + i] = xr_col[s * XR_CT + i];
        i = i + 1;
    }
    i = 0;
    while i < XR_MH fuel XR_MH {
        xr_seen[d * XR_MH + i] = xr_seen[s * XR_MH + i];
        i = i + 1;
    }
    i = 0;
    while i < XR_MR fuel XR_MR {
        xr_ring[d * XR_MR + i] = xr_ring[s * XR_MR + i];
        i = i + 1;
    }
    i = 0;
    while i < XR_MA fuel XR_MA {
        xr_n2d[d * XR_MA + i] = xr_n2d[s * XR_MA + i];
        i = i + 1;
    }
    xr_ptr[d] = xr_ptr[s];
    if xr_xon == 1 {
        i = 0;
        while i < XR_NX fuel XR_NX {
            xr_x[d * XR_NX + i] = xr_x[s * XR_NX + i];
            i = i + 1;
        }
    }
    return 0;
}

// State slot d with every cell 0.
fn xr_clear(d: u64) -> u64 {
    if d >= XR_NS {
        rt_fatal(XR_BAD);
        return 0;
    }
    let i = 0;
    while i < XR_TA fuel XR_TA {
        xr_bal[d * XR_TA + i] = 0;
        i = i + 1;
    }
    i = 0;
    while i < XR_MT fuel XR_MT {
        xr_fm[d * XR_MT + i] = 0;
        xr_cred[d * XR_MT + i] = 0;
        i = i + 1;
    }
    i = 0;
    while i < XR_CT fuel XR_CT {
        xr_col[d * XR_CT + i] = 0;
        i = i + 1;
    }
    i = 0;
    while i < XR_MH fuel XR_MH {
        xr_seen[d * XR_MH + i] = 0;
        i = i + 1;
    }
    i = 0;
    while i < XR_MR fuel XR_MR {
        xr_ring[d * XR_MR + i] = 0;
        i = i + 1;
    }
    i = 0;
    while i < XR_MA fuel XR_MA {
        xr_n2d[d * XR_MA + i] = 0;
        i = i + 1;
    }
    xr_ptr[d] = 0;
    if xr_xon == 1 {
        i = 0;
        while i < XR_NX fuel XR_NX {
            xr_x[d * XR_NX + i] = 0;
            i = i + 1;
        }
    }
    return 0;
}

// ---- blocks -----------------------------------------------------------------
var xr_tx: [u64; 4096];              // [block][tx][field]
var xr_bn: [Len; 4];                 // [block]: transactions

fn xr_f(b: u64, j: u64, f: u64) -> u64 {
    if b >= XR_NB || j >= XR_MN || f >= XR_NF {
        rt_fatal(XR_BAD);
        return 0;
    }
    return xr_tx[(b * XR_MN + j) * XR_NF + f];
}

fn xr_fset(b: u64, j: u64, f: u64, v: u64) -> u64 {
    if b >= XR_NB || j >= XR_MN || f >= XR_NF {
        rt_fatal(XR_BAD);
        return 0;
    }
    xr_tx[(b * XR_MN + j) * XR_NF + f] = v;
    return 0;
}

fn xr_len(b: u64) -> Len {
    if b >= XR_NB {
        rt_fatal(XR_BAD);
        return 0;
    }
    let n = xr_bn[b];
    if n > XR_MN {
        rt_fatal(XR_BAD);
        return 0;
    }
    return n;
}

fn xr_setlen(b: u64, n: u64) -> u64 {
    if b >= XR_NB || n > XR_MN {
        rt_fatal(XR_BAD);
        return 0;
    }
    xr_bn[b] = n;
    return 0;
}

// Transaction j of block sb copied to position k of block db.
fn xr_txcopy(db: u64, k: u64, sb: u64, j: u64) -> u64 {
    let f = 0;
    while f < XR_NF fuel XR_NF {
        xr_fset(db, k, f, xr_f(sb, j, f));
        f = f + 1;
    }
    return 0;
}

// Appends transaction j of block sb to block db: 1, or 0 when db is full.
fn xr_append(db: u64, sb: u64, j: u64) -> u64 {
    let n = xr_len(db);
    if n >= XR_MN {
        return 0;
    }
    xr_txcopy(db, n, sb, j);
    xr_setlen(db, n + 1);
    return 1;
}

// ---- results ------------------------------------------------------------------
// Per transaction of the block a result slot ran: valid, status (1 the call
// succeeded), gas used, cumulative gas, and why it is invalid (hd_aa's
// hd_inv numbers; 0 when valid). Per slot: the block's bloom and gas.
var xr_rv: [u64; 192];
var xr_rst: [u64; 192];
var xr_rg: [u64; 192];
var xr_rcum: [u64; 192];
var xr_rinv: [u64; 192];
var xr_rbloom: [u64; 3];
var xr_rgas: [Gas; 3];
var xr_rn: [u64; 3];                 // transactions in the result

fn xr_res_set(r: u64, j: u64, v: u64, st: u64, g: u64, cum: u64, inv: u64) -> u64 {
    if r >= XR_NR || j >= XR_MN {
        rt_fatal(XR_BAD);
        return 0;
    }
    let i = r * XR_MN + j;
    xr_rv[i] = v;
    xr_rst[i] = st;
    xr_rg[i] = g;
    xr_rcum[i] = cum;
    xr_rinv[i] = inv;
    return 0;
}

// Field q of row j in slot r: 0 valid, 1 status, 2 gas, 3 cumulative gas,
// 4 the invalid reason.
fn xr_res(r: u64, j: u64, q: u64) -> u64 {
    if r >= XR_NR || j >= XR_MN {
        rt_fatal(XR_BAD);
        return 0;
    }
    let i = r * XR_MN + j;
    if q == 0 {
        return xr_rv[i];
    }
    if q == 1 {
        return xr_rst[i];
    }
    if q == 2 {
        return xr_rg[i];
    }
    if q == 3 {
        return xr_rcum[i];
    }
    return xr_rinv[i];
}

fn xr_res_v(r: u64, j: u64) -> u64 {
    return xr_res(r, j, 0);
}

fn xr_res_begin(r: u64, n: u64) -> u64 {
    if r >= XR_NR || n > XR_MN {
        rt_fatal(XR_BAD);
        return 0;
    }
    let j = 0;
    while j < XR_MN fuel XR_MN {
        xr_res_set(r, j, 0, 0, 0, 0, 0);
        j = j + 1;
    }
    xr_rbloom[r] = 0;
    xr_rgas[r] = 0;
    xr_rn[r] = n;
    return 0;
}

fn xr_res_bloom(r: u64, bits: u64) -> u64 {
    if r >= XR_NR {
        rt_fatal(XR_BAD);
        return 0;
    }
    xr_rbloom[r] = xr_rbloom[r] | bits;
    return 0;
}

// Adds g to slot r's block gas: the new cumulative gas.
fn xr_res_gas(r: u64, g: Gas) -> Gas {
    if r >= XR_NR {
        rt_fatal(XR_BAD);
        return 0;
    }
    let c = xr_add(xr_rgas[r], g);
    xr_rgas[r] = c;
    return c;
}

fn xr_res_n(r: u64) -> u64 {
    if r >= XR_NR {
        rt_fatal(XR_BAD);
        return 0;
    }
    let n = xr_rn[r];
    if n > XR_MN {
        rt_fatal(XR_BAD);
        return 0;
    }
    return n;
}

// ---- the checks every model shares ----------------------------------------
// hd_aa's checks of transaction j of block b that read only its own fields
// and the block and come before the fee check (node/handler.tl: price
// 2275, gas limit 2283, now >= valid_before 2304, intrinsic 2525, self
// sponsorship 2544): 0, or the hd_inv number.
fn xr_static_pre(b: u64, j: u64) -> u64 {
    let kind = XrKind(xr_f(b, j, XF_KIND));
    let maxf = xr_f(b, j, XF_MAXF);
    let prio = xr_f(b, j, XF_PRIO);
    let gl = xr_f(b, j, XF_GL);
    let vb = xr_f(b, j, XF_VB);
    if prio > maxf || maxf < xr_bf {
        return 1;
    }
    if gl > xr_bgl {
        return 2;
    }
    if vb != 0 && xr_now >= vb {
        return 4;
    }
    if gl < XR_INTR {
        return 10;
    }
    if kind == XrKind.Spon && xr_f(b, j, XF_PAY) == xr_f(b, j, XF_SND) {
        return 12;                   // SelfSponsoredFeePayer (T2+)
    }
    if maxf >= XR_PMAX || prio >= XR_PMAX || gl >= XR_PMAX || xr_bf >= XR_PMAX {
        return 1;
    }
    return 0;
}

// The checks on the transaction's own fields that come after the fee
// check (handler.tl:2693): an expiring nonce without valid_before (16 at
// 2723), then hd_ftn_mark's window, valid_before in (now, now + xr_mexp]
// (its error 3, reported as hd_inv 17 at 2756; handler_ft.tl:590, 300 s
// there). 0, or the hd_inv number.
fn xr_static_post(b: u64, j: u64) -> u64 {
    let kind = XrKind(xr_f(b, j, XF_KIND));
    let vb = xr_f(b, j, XF_VB);
    if kind != XrKind.TwoD {
        if vb == 0 {
            return 16;
        }
        if vb <= xr_now || vb - xr_now > xr_mexp {
            return 17;               // hd_ftn_mark 3: the window
        }
    }
    return 0;
}

// Every check of transaction j of block b that reads only its own fields
// and the block: 0, or the first failing one's hd_inv number in the order
// above (the fee check, which reads state, falls between the two groups).
fn xr_static(b: u64, j: u64) -> u64 {
    let k = xr_static_pre(b, j);
    if k != 0 {
        return k;
    }
    return xr_static_post(b, j);
}

// The effective gas price: min(max fee, base fee + priority fee).
fn xr_price(b: u64, j: u64) -> u64 {
    let maxf = xr_f(b, j, XF_MAXF);
    let p = xr_add(xr_bf, xr_f(b, j, XF_PRIO));
    return xr_min(maxf, p);
}

// hd_ftn_mark's checks of hash h at the ring position p of state s: 0 when
// it would mark; 4 a live hash (replay), 6 the slot's old entry not expired
// (ExpiringNonceSetFull). The window is xr_static's.
fn xr_mark_check(s: u64, h: u64, p: u64) -> u64 {
    if xr_seen_get(s, h) > xr_now {
        return 4;
    }
    let old = xr_ring_get(s, p);
    if old != 0 && xr_seen_get(s, old) > xr_now {
        return 6;
    }
    return 0;
}

// hd_ftn_mark's writes at the ring pointer of state s: the old entry's seen
// word cleared, the ring slot and seen[h] written, the pointer advanced.
fn xr_mark_apply(s: u64, h: u64, vb: u64) -> u64 {
    let p = xr_ptr_get(s);
    if xr_rs == 0 || xr_rs > XR_MR || p >= xr_rs {
        rt_fatal(XR_BAD);
        return 0;
    }
    let old = xr_ring_get(s, p);
    if old != 0 {
        xr_seen_set(s, old, 0);
        xr_s_evict = wadd(xr_s_evict, 1);
    }
    xr_ring_set(s, p, h);
    xr_seen_set(s, h, vb);
    let np = p + 1;
    if np >= xr_rs {
        np = 0;
    }
    xr_ptr_set(s, np);
    return 0;
}

// ---- the call's gas ------------------------------------------------------------
var xr_c_rf: u64;                    // the call's refund
var xr_c_mint: u64;                  // x -> 0 writes (a credit minted)
var xr_c_pend: u64;                  // 0 -> x writes paid in Refund mode
var xr_c_cw: u64;                    // 1: the credits slot is warm
var xr_c_ch: u64;                    // 1: the credits slot changed in this tx
var xr_c_st: u64;                    // 1: the call succeeded
var xr_c_used: u64;                  // gas the call used
var xr_c_burn: u64;                  // credits burnt at settlement

// One SSTORE of val to a slot whose value was orig at the transaction's
// start and is cur now (node/handler_ft.tl hd_ftt_sg with the T7 table):
// its gas; its refund added to xr_c_rf.
fn xr_sst(orig: u64, cur: u64, val: u64) -> u64 {
    if cur == val {
        return XR_WARM;
    }
    if orig == cur {
        if orig == 0 {
            return XR_SET;
        }
        return XR_RESET;             // the clear refund is 0 from T7
    }
    if orig == val {
        if orig == 0 {
            xr_c_rf = xr_add(xr_c_rf, XR_SET_RF);
        } else {
            xr_c_rf = xr_add(xr_c_rf, XR_RESET - XR_WARM);
        }
    }
    return XR_WARM;
}

// TIP-1060 (node/pc.tl np_sstore: exec/tempo.tl tp_sstore_credits, or
// np_credit_read) after an SSTORE of a token balance from cur to val, in
// the default Refund mode: its gas. nc: the slot is non-creditable (the
// fee payer's balance in the fee token, which collect_fee marks), so an
// x -> 0 there only reads the credit counter.
fn xr_credits(cur: u64, val: u64, nc: u64) -> u64 {
    let pz = cur == 0;
    let nz = val == 0;
    if pz == nz {
        return 0;
    }
    let g = XR_WARM;
    if xr_c_cw == 0 {
        g = g + (XR_COLD - XR_WARM);
        xr_c_cw = 1;
    }
    if pz == 0 && nc == 1 {
        return g;
    }
    if pz == 0 {
        xr_c_mint = xr_add(xr_c_mint, 1);
        if xr_c_ch == 0 {
            g = g + (XR_RESET - XR_WARM);    // the credits slot's first change: clean
            xr_c_ch = 1;
        }
    } else {
        g = g + XR_CREDIT;
        xr_c_pend = xr_add(xr_c_pend, 1);
    }
    return g;
}

// The transfer call (node/handler_ft.tl hd_ftt_call's steps, or
// ev_precompile's for the cases the lane leaves to it) from values: wt the
// token's paused, policy and binding slots warm (the fee path read them:
// fee token == transfer token), fw the sender's balance slot warm (read
// and written by the fee precharge), tw the recipient's slot warm, self
// the recipient is the sender; of and cf the sender's balance at the
// transaction's start and now, ot and ct the recipient's (unused for
// self), amt, cr the token's credit counter now, rem the gas left after
// intrinsic. Sets xr_c_st, xr_c_used, xr_c_rf, xr_c_mint and xr_c_burn.
fn xr_call(wt: u64, fw: u64, tw: u64, self: u64, of: u64, cf: u64, ot: u64, ct: u64, amt: u64, cr: u64, rem: u64) -> u64 {
    xr_c_rf = 0;
    xr_c_mint = 0;
    xr_c_pend = 0;
    xr_c_cw = 0;
    xr_c_ch = 0;
    xr_c_burn = 0;
    xr_c_st = 0;
    xr_c_used = 0;
    if of > XR_VMAX || cf > XR_VMAX || ot > XR_VMAX || ct > XR_VMAX || amt > XR_VMAX || cr > XR_VMAX {
        rt_fatal(XR_BAD);
        return 0;
    }
    // input (3 words), the token account (warm: hd_aa warmed the call's
    // target), paused, the registry binding, the legacy policy slot, the
    // keychain TLOAD, receive_policies[to], balances[from]
    let ts = XR_COLD;
    if wt == 1 {
        ts = XR_WARM;
    }
    let g = 90 + XR_WARM + 3 * ts + XR_WARM + XR_COLD;
    if fw == 1 {
        g = g + XR_WARM;
    } else {
        g = g + XR_COLD;
    }
    if cf < amt {
        // InsufficientBalance: the call reverts with the gas so far
        if g > rem {
            xr_c_used = rem;
        } else {
            xr_c_used = g;
        }
        xr_s_rev = wadd(xr_s_rev, 1);
        return 0;
    }
    let nf = cf - amt;
    g = g + xr_sst(of, cf, nf);
    g = g + xr_credits(cf, nf, fw);
    // balances[to]
    let o2 = ot;
    let c2 = ct;
    if self == 1 {
        o2 = of;
        c2 = nf;
    }
    let n2 = xr_add(c2, amt);
    if tw == 1 || self == 1 {
        g = g + XR_WARM;
    } else {
        g = g + XR_COLD;
    }
    g = g + xr_sst(o2, c2, n2);
    g = g + xr_credits(c2, n2, 0);
    g = g + XR_LOG;
    if g > rem {
        // out of gas: everything the call wrote is undone, all gas spent
        xr_c_used = rem;
        xr_c_rf = 0;
        xr_c_mint = 0;
        xr_c_pend = 0;
        xr_s_oog = wadd(xr_s_oog, 1);
        return 0;
    }
    // tp_settle_credits: burn min(pending, credits) and refund each
    let have = xr_add(cr, xr_c_mint);
    let c = xr_min(xr_c_pend, have);
    if c > 1024 {
        rt_fatal(XR_BAD);
        return 0;
    }
    xr_c_burn = c;
    xr_c_rf = xr_add(xr_c_rf, c * XR_CREDIT);
    xr_c_st = 1;
    xr_c_used = g;
    return 0;
}

// Gas the transaction used: intrinsic plus the call's, less the refund
// (capped at gas used / 1 from T7), at least the floor; all of gl when
// the call ran out of gas.
fn xr_tx_used(gl: u64, oog: u64) -> u64 {
    if oog == 1 {
        return gl;
    }
    let used = xr_add(XR_INTR, xr_c_used);
    let rf = xr_c_rf;
    if rf >= used {
        used = 0;
    } else {
        used = used - rf;
    }
    if used < XR_FLOOR {
        used = XR_FLOOR;
    }
    if used > gl {
        rt_fatal(XR_BAD);
        return 0;
    }
    return used;
}

// ---- sequential execution ----------------------------------------------------
// Why the last xr_seq_tx's hd_inv 17 (or none) was raised: hd_ftn_mark's
// error, 3 the window, 4 a live hash (replay), 6 the ring slot's old entry
// not expired; 0 for every other outcome.
var xr_last_mark: u64;

// Transaction j of block b on state s, its result in row j of slot r: the
// gas it used (0 when invalid; an invalid transaction writes nothing).
fn xr_seq_tx(s: u64, b: u64, j: u64, r: u64) -> u64 {
    let kind = XrKind(xr_f(b, j, XF_KIND));
    if kind >= XrKind.Mint {
        return xr_seq_gen(s, b, j, r);
    }
    let snd = xr_f(b, j, XF_SND);
    let rcp = xr_f(b, j, XF_RCP);
    let pay = snd;
    if kind == XrKind.Spon {
        pay = xr_f(b, j, XF_PAY);
    }
    let ftk = xr_f(b, j, XF_FTK);
    let ttk = xr_f(b, j, XF_TTK);
    let amt = xr_f(b, j, XF_AMT);
    let gl = xr_f(b, j, XF_GL);
    let h = xr_f(b, j, XF_HASH);
    let vb = xr_f(b, j, XF_VB);
    if snd >= XR_MA || rcp >= XR_MA || pay >= XR_MA || ftk >= XR_MT || ttk >= XR_MT || h >= XR_MH || h == 0 || amt > XR_VMAX {
        rt_fatal(XR_BAD);
        return 0;
    }
    xr_last_mark = 0;
    let inv = xr_static_pre(b, j);
    if inv != 0 {
        xr_res_set(r, j, 0, 0, 0, xr_res_gas(r, 0), inv);
        return 0;
    }
    let price = xr_price(b, j);
    let maxw = xr_spend(gl, xr_f(b, j, XF_MAXF));
    let coll = xr_spend(gl, price);
    // hd_ftf_resolve / hd_fee_check: the payer's balance covers gl * max fee
    let pb = xr_bal_get(s, ftk, pay);
    if pb < maxw {
        xr_res_set(r, j, 0, 0, 0, xr_res_gas(r, 0), 31);
        return 0;
    }
    // valid_before present, then the expiring nonce's window
    inv = xr_static_post(b, j);
    if inv != 0 {
        if inv == 17 {
            xr_last_mark = 3;
        }
        xr_res_set(r, j, 0, 0, 0, xr_res_gas(r, 0), inv);
        return 0;
    }
    // the nonce
    if kind == XrKind.TwoD {
        let nn = xr_n2d_get(s, snd);
        if nn != xr_f(b, j, XF_NONCE) {
            xr_res_set(r, j, 0, 0, 0, xr_res_gas(r, 0), 18);
            return 0;
        }
        xr_n2d_set(s, snd, xr_add(nn, 1));
    } else {
        let m = xr_mark_check(s, h, xr_ptr_get(s));
        if m != 0 {
            xr_last_mark = m;
            if m == 6 {
                xr_s_live = wadd(xr_s_live, 1);
            }
            xr_res_set(r, j, 0, 0, 0, xr_res_gas(r, 0), 17);
            return 0;
        }
        xr_mark_apply(s, h, vb);
    }
    // hd_ftf_pre: the payer less coll, the fee manager plus coll (coll <=
    // maxw <= the balance, unchanged since the check)
    xr_bal_set(s, ftk, pay, xr_sub(pb, coll));
    xr_fm_set(s, ftk, xr_add(xr_fm_get(s, ftk), coll));
    // the call
    let wt = ftk == ttk;
    let fw = wt && pay == snd;
    let cf = xr_bal_get(s, ttk, snd);
    let of = cf;
    if fw {
        of = xr_add(cf, coll);
    }
    let self = rcp == snd;
    let tw = wt && rcp == pay;
    let ct = xr_bal_get(s, ttk, rcp);
    let ot = ct;
    if tw && self == 0 {
        ot = xr_add(ct, coll);
    }
    xr_call(wt, fw, tw, self, of, cf, ot, ct, amt, xr_cred_get(s, ttk), xr_sub(gl, XR_INTR));
    let st = xr_c_st;
    let oog = 0;
    if st == 0 && xr_c_used == xr_sub(gl, XR_INTR) {
        oog = 1;
    }
    let used = xr_tx_used(gl, oog);
    if st == 1 {
        xr_bal_set(s, ttk, snd, xr_sub(cf, amt));
        xr_bal_set(s, ttk, rcp, xr_add(xr_bal_get(s, ttk, rcp), amt));
        let cr = xr_add(xr_cred_get(s, ttk), xr_c_mint);
        xr_cred_set(s, ttk, xr_sub(cr, xr_c_burn));
        xr_s_mint = wadd(xr_s_mint, xr_c_mint);
        xr_s_burn = wadd(xr_s_burn, xr_c_burn);
        xr_res_bloom(r, xr_bit(ttk, snd, rcp));
    }
    // hd_ftf_post: the refund back to the payer (the fee manager less it;
    // an underflow writes nothing), then collected_fees += actual
    let actual = xr_spend(used, price);
    let rf = xr_sub(coll, actual);
    if rf != 0 {
        let fmb = xr_fm_get(s, ftk);
        if fmb >= rf {
            xr_fm_set(s, ftk, fmb - rf);
        }
        xr_bal_set(s, ftk, pay, xr_add(xr_bal_get(s, ftk, pay), rf));
    }
    if actual != 0 {
        xr_col_add(s, xr_cb, ftk, actual);
    }
    xr_res_bloom(r, xr_bit(ftk, pay, XR_MA));
    xr_res_set(r, j, 1, st, used, xr_res_gas(r, used), 0);
    return used;
}

// Block b on state c, the result in state d and result slot r.
fn xr_seq_block(c: u64, d: u64, b: u64, r: u64) -> u64 {
    let n = xr_len(b);
    xr_copy(d, c);
    xr_res_begin(r, n);
    let j = 0;
    while j < n && j < XR_MN fuel XR_MN {
        xr_seq_tx(d, b, j, r);
        j = j + 1;
    }
    return 0;
}

// ---- the parallel model ---------------------------------------------------------
// The parallel segment: the leading hot transactions of block b.
fn xr_segment(b: u64) -> u64 {
    let n = xr_len(b);
    let j = 0;
    while j < n && j < XR_MN && xr_f(b, j, XF_KIND) == XrKind.Hot fuel XR_MN {
        j = j + 1;
    }
    return j;
}

// Per segment position: the ring slot it marks, the old entry there in the
// committed state, its flag (0: none), and the phase A outputs its sender's
// shard writes (status, gas used, coll, actual, credit mints and burns).
var xr_pslot: [u64; 64];
var xr_pold: [u64; 64];
var xr_pf: [u64; 64];
var xr_ast: [u64; 64];
var xr_agas: [Gas; 64];
var xr_acoll: [u64; 64];
var xr_aact: [u64; 64];
var xr_amint: [u64; 64];
var xr_aburn: [u64; 64];
// Phase A's debits: [shard][token][account], each shard its own accounts.
var xr_dk: [u64; 2048];
// XrMut.Credits: every transfer credit of the segment, [token][account].
var xr_cin: [u64; 256];

fn xr_dk_get(k: u64, t: u64, a: u64) -> u64 {
    if k >= XR_MK || t >= XR_MT || a >= XR_MA {
        rt_fatal(XR_BAD);
        return 0;
    }
    return xr_dk[(k * XR_MT + t) * XR_MA + a];
}

fn xr_dk_add(k: u64, t: u64, a: u64, v: u64) -> u64 {
    if k >= XR_MK || t >= XR_MT || a >= XR_MA {
        rt_fatal(XR_BAD);
        return 0;
    }
    let i = (k * XR_MT + t) * XR_MA + a;
    xr_dk[i] = xr_add(xr_dk[i], v);
    return 0;
}

fn xr_cin_get(t: u64, a: u64) -> u64 {
    if t >= XR_MT || a >= XR_MA {
        rt_fatal(XR_BAD);
        return 0;
    }
    return xr_cin[t * XR_MA + a];
}

// Position j's flag (0: none).
fn xr_pget(j: u64) -> u64 {
    if j >= XR_MN {
        rt_fatal(XR_BAD);
        return 0;
    }
    return xr_pf[j];
}

// Flags position j with reason f unless it is flagged already.
fn xr_pflag(j: u64, f: u64) -> u64 {
    if j >= XR_MN {
        rt_fatal(XR_BAD);
        return 0;
    }
    if xr_pf[j] == 0 {
        xr_pf[j] = f;
    }
    return 0;
}

// The plan: a pure function of the block and the committed ring, which any
// shard can compute alone. Position j marks slot (ptr + j) mod the ring
// size; past the ring's size the segment would overwrite its own entries
// (still live: valid_before > now), so it is flagged.
fn xr_par_plan(c: u64, b: u64, n: u64, mutant: XrMut) -> u64 {
    if xr_rs == 0 || xr_rs > XR_MR || n > XR_MN {
        rt_fatal(XR_BAD);
        return 0;
    }
    let p = xr_ptr_get(c);
    if p >= xr_rs {
        rt_fatal(XR_BAD);
        return 0;
    }
    let j = 0;
    while j < XR_MN fuel XR_MN {
        xr_pf[j] = 0;
        xr_pslot[j] = 0;
        xr_pold[j] = 0;
        xr_ast[j] = 0;
        xr_agas[j] = 0;
        xr_acoll[j] = 0;
        xr_aact[j] = 0;
        xr_amint[j] = 0;
        xr_aburn[j] = 0;
        j = j + 1;
    }
    let q = p;
    j = 0;
    while j < n && j < XR_MN fuel XR_MN {
        xr_pslot[j] = q;
        xr_pold[j] = xr_ring_get(c, q);
        q = q + 1;
        if q >= xr_rs {
            q = 0;
        }
        j = j + 1;
    }
    if mutant == XrMut.Nonce {
        return 0;
    }
    // in-segment conflicts, flagged at the later position: a position past
    // the ring's size, a hash an earlier position marks, and an old entry
    // an earlier position inserted (sequentially still live there: 6). An
    // eviction before the insert of the same hash is no conflict: the
    // merge applies every eviction before every insert.
    j = 0;
    while j < n && j < XR_MN fuel XR_MN {
        if j >= xr_rs {
            xr_pflag(j, XrWhy.Wrap);
        }
        let h = xr_f(b, j, XF_HASH);
        let old = xr_pold[j];
        let i = 0;
        while i < j fuel XR_MN {
            let hi = xr_f(b, i, XF_HASH);
            if hi == h {
                xr_pflag(j, XrWhy.Dup);
            }
            if old != 0 && hi == old {
                xr_pflag(j, XrWhy.Evict);
            }
            i = i + 1;
        }
        j = j + 1;
    }
    return 0;
}

// The credits each account receives from the segment's transfers
// (XrMut.Credits only: what a debit check that counts credits would add).
fn xr_par_cin(b: u64, n: u64) -> u64 {
    let i = 0;
    while i < XR_TA fuel XR_TA {
        xr_cin[i] = 0;
        i = i + 1;
    }
    let j = 0;
    while j < n && j < XR_MN fuel XR_MN {
        let t = xr_f(b, j, XF_TTK);
        let a = xr_f(b, j, XF_RCP);
        if t >= XR_MT || a >= XR_MA {
            rt_fatal(XR_BAD);
            return 0;
        }
        xr_cin[t * XR_MA + a] = xr_add(xr_cin[t * XR_MA + a], xr_f(b, j, XF_AMT));
        j = j + 1;
    }
    return 0;
}

// The committed balance v less debits dd, 0 when they exceed it (only a
// mutant's debits can: every debit phase A counts passed this bound).
fn xr_bound(v: u64, dd: u64) -> u64 {
    if dd > v {
        xr_merr = wadd(xr_merr, 1);
        return 0;
    }
    return v - dd;
}

// Phase A for segment position j, sender owned by shard k.
fn xr_par_tx(c: u64, b: u64, j: u64, k: u64, mutant: XrMut) -> u64 {
    let snd = xr_f(b, j, XF_SND);
    let rcp = xr_f(b, j, XF_RCP);
    let ftk = xr_f(b, j, XF_FTK);
    let ttk = xr_f(b, j, XF_TTK);
    let amt = xr_f(b, j, XF_AMT);
    let gl = xr_f(b, j, XF_GL);
    let h = xr_f(b, j, XF_HASH);
    if snd >= XR_MA || rcp >= XR_MA || ftk >= XR_MT || ttk >= XR_MT || h >= XR_MH || h == 0 || amt > XR_VMAX || j >= XR_MN {
        rt_fatal(XR_BAD);
        return 0;
    }
    if xr_static(b, j) != 0 {
        xr_pflag(j, XrWhy.Static);
        return 0;
    }
    // the nonce at its planned slot, against the committed seen and ring
    if xr_mark_check(c, h, xr_pslot[j]) != 0 {
        if xr_seen_get(c, h) > xr_now {
            xr_pflag(j, XrWhy.Seen);
        } else {
            xr_pflag(j, XrWhy.Old);
        }
        return 0;
    }
    let price = xr_price(b, j);
    let maxw = xr_spend(gl, xr_f(b, j, XF_MAXF));
    let coll = xr_spend(gl, price);
    // the fee check against committed - own debits
    let lf = xr_bound(xr_bal_get(c, ftk, snd), xr_dk_get(k, ftk, snd));
    if mutant == XrMut.Credits {
        lf = xr_add(lf, xr_cin_get(ftk, snd));
    }
    if lf < maxw {
        xr_pflag(j, XrWhy.Fee);
        return 0;
    }
    // the transfer against committed - own debits (less this coll when the
    // fee token is the transfer's)
    let wt = ftk == ttk;
    let of = xr_bound(xr_bal_get(c, ttk, snd), xr_dk_get(k, ttk, snd));
    if mutant == XrMut.Credits {
        of = xr_add(of, xr_cin_get(ttk, snd));
    }
    let cf = of;
    if wt {
        cf = xr_sub(of, coll);
    }
    if cf < amt {
        xr_pflag(j, XrWhy.Amt);
        return 0;
    }
    let self = rcp == snd;
    let ct = xr_bal_get(c, ttk, rcp);
    if mutant != XrMut.NoZero && amt != 0 {
        // the gas of both SSTOREs and TIP-1060 depend on which balances are
        // 0: the sender's may reach 0 only when this bound does
        if cf - amt == 0 {
            xr_pflag(j, XrWhy.ZSnd);
            return 0;
        }
        // the recipient's committed balance must be nonzero (the merge then
        // checks no debit in the block can bring it to 0)
        if self == 0 && ct == 0 {
            xr_pflag(j, XrWhy.ZRcp);
            return 0;
        }
    }
    xr_call(wt, wt, 0, self, of, cf, ct, ct, amt, xr_cred_get(c, ttk), xr_sub(gl, XR_INTR));
    let oog = 0;
    if xr_c_st == 0 && xr_c_used == xr_sub(gl, XR_INTR) {
        oog = 1;
    }
    let used = xr_tx_used(gl, oog);
    let actual = xr_spend(used, price);
    xr_dk_add(k, ftk, snd, coll);
    if xr_c_st == 1 {
        xr_dk_add(k, ttk, snd, amt);
    }
    xr_ast[j] = xr_c_st;
    xr_agas[j] = used;
    xr_acoll[j] = coll;
    xr_aact[j] = actual;
    xr_amint[j] = xr_c_mint;
    xr_aburn[j] = xr_c_burn;
    return 0;
}

// Phase A, shard k of nk: its senders' segment transactions in block order
// against the committed state c (read only) less the shard's own earlier
// debits, every same-block credit ignored. Writes only its own debit rows
// and its own transactions' phase A outputs.
fn xr_par_shard(c: u64, b: u64, n: u64, k: u64, nk: u64, mutant: XrMut) -> u64 {
    if nk == 0 || nk > XR_MK || k >= nk {
        rt_fatal(XR_BAD);
        return 0;
    }
    let i = 0;
    while i < XR_TA fuel XR_TA {
        xr_dk[k * XR_TA + i] = 0;
        i = i + 1;
    }
    let j = 0;
    while j < n && j < XR_MN fuel XR_MN {
        let snd = xr_f(b, j, XF_SND);
        if snd % nk == k {
            xr_par_tx(c, b, j, k, mutant);
        }
        j = j + 1;
    }
    return 0;
}

// Account a's debits in token t over the whole segment (its shard's row).
fn xr_dtot(nk: u64, t: u64, a: u64) -> u64 {
    if nk == 0 || nk > XR_MK {
        rt_fatal(XR_BAD);
        return 0;
    }
    return xr_dk_get(a % nk, t, a);
}

// The merge: debits, credits, fees and nonce writes as commutative deltas,
// owner shard by owner shard (in reverse, to show the order is free); the
// receipts' cumulative gas as a prefix sum and the bloom as an OR.
fn xr_par_merge(c: u64, d: u64, b: u64, n: u64, nk: u64, r: u64, mutant: XrMut) -> u64 {
    if nk == 0 || nk > XR_MK || n > XR_MN || xr_rs == 0 || xr_rs > XR_MR {
        rt_fatal(XR_BAD);
        return 0;
    }
    xr_copy(d, c);
    xr_res_begin(r, xr_len(b));
    let kk = nk;
    while kk > 0 fuel XR_MK {
        let k = kk - 1;
        // the shard's accounts less their debits
        let t = 0;
        while t < XR_MT fuel XR_MT {
            let a = 0;
            while a < XR_MA fuel XR_MA {
                if a % nk == k {
                    let v = xr_bal_get(d, t, a);
                    let dd = xr_dk_get(k, t, a);
                    let nv = 0;
                    if dd > v {
                        xr_merr = wadd(xr_merr, 1);
                    } else {
                        nv = v - dd;
                    }
                    xr_bal_set(d, t, a, nv);
                }
                a = a + 1;
            }
            t = t + 1;
        }
        // then the credits to them: transfers and fee refunds
        let j = 0;
        while j < n && j < XR_MN fuel XR_MN {
            let rcp = xr_f(b, j, XF_RCP);
            let snd = xr_f(b, j, XF_SND);
            let ttk = xr_f(b, j, XF_TTK);
            let ftk = xr_f(b, j, XF_FTK);
            if xr_ast[j] == 1 && rcp % nk == k {
                xr_bal_set(d, ttk, rcp, xr_add(xr_bal_get(d, ttk, rcp), xr_f(b, j, XF_AMT)));
            }
            if snd % nk == k {
                let rf = xr_sub(xr_acoll[j], xr_aact[j]);
                xr_bal_set(d, ftk, snd, xr_add(xr_bal_get(d, ftk, snd), rf));
            }
            j = j + 1;
        }
        kk = kk - 1;
    }
    // fees: the fee manager keeps coll - refund = actual, collected_fees
    // gains actual; credit counters (no change unless XrMut.NoZero)
    let j = 0;
    while j < n && j < XR_MN fuel XR_MN {
        let ftk = xr_f(b, j, XF_FTK);
        let ttk = xr_f(b, j, XF_TTK);
        let act = xr_aact[j];
        xr_fm_set(d, ftk, xr_add(xr_fm_get(d, ftk), act));
        if act != 0 {
            xr_col_add(d, xr_cb, ftk, act);
        }
        let cr = xr_add(xr_cred_get(d, ttk), xr_amint[j]);
        let bu = xr_aburn[j];
        let nc = 0;
        if bu > cr {
            xr_merr = wadd(xr_merr, 1);
        } else {
            nc = cr - bu;
        }
        xr_cred_set(d, ttk, nc);
        j = j + 1;
    }
    // the nonce: every eviction, then every insert (XrMut.Order: the other
    // way round), the ring slots and the pointer
    let pass = 0;
    while pass < 2 fuel 2 {
        j = 0;
        while j < n && j < XR_MN fuel XR_MN {
            let ins = pass == 1;
            if mutant == XrMut.Order {
                ins = pass == 0;
            }
            if ins {
                let h = xr_f(b, j, XF_HASH);
                xr_seen_set(d, h, xr_f(b, j, XF_VB));
                xr_ring_set(d, xr_pslot[j], h);
            } else if xr_pold[j] != 0 {
                xr_seen_set(d, xr_pold[j], 0);
            }
            j = j + 1;
        }
        pass = pass + 1;
    }
    let p = xr_add(xr_ptr_get(c), n) % xr_rs;
    xr_ptr_set(d, p);
    // receipts
    j = 0;
    while j < n && j < XR_MN fuel XR_MN {
        let g = xr_agas[j];
        xr_res_set(r, j, 1, xr_ast[j], g, xr_res_gas(r, g), 0);
        let snd = xr_f(b, j, XF_SND);
        if xr_ast[j] == 1 {
            xr_res_bloom(r, xr_bit(xr_f(b, j, XF_TTK), snd, xr_f(b, j, XF_RCP)));
        }
        xr_res_bloom(r, xr_bit(xr_f(b, j, XF_FTK), snd, XR_MA));
        j = j + 1;
    }
    return 0;
}

// Block b on committed state c with nk shards: the merged state in d, the
// results in slot r. Returns the number of flagged positions (0: the
// parallel result is the block's); xr_pf holds each position's reason.
var xr_pn: u64;                      // the last run's segment length

fn xr_par_block(c: u64, d: u64, b: u64, nk: u64, r: u64, mutant: XrMut) -> u64 {
    let n = xr_segment(b);
    xr_pn = n;
    xr_par_plan(c, b, n, mutant);
    if mutant == XrMut.Credits {
        xr_par_cin(b, n);
    }
    // phase A: the shards, which share only c and the block
    let k = 0;
    while k < nk && k < XR_MK fuel XR_MK {
        xr_par_shard(c, b, n, k, nk, mutant);
        k = k + 1;
    }
    // the merge's check: a credited recipient whose committed balance its
    // own debits in the block could bring to 0
    let j = 0;
    while j < n && j < XR_MN fuel XR_MN {
        let rcp = xr_f(b, j, XF_RCP);
        let ttk = xr_f(b, j, XF_TTK);
        if mutant != XrMut.NoZero && xr_pf[j] == 0 && rcp != xr_f(b, j, XF_SND) && xr_f(b, j, XF_AMT) != 0 {
            if xr_bal_get(c, ttk, rcp) <= xr_dtot(nk, ttk, rcp) {
                xr_pflag(j, XrWhy.ZRcp);
            }
        }
        j = j + 1;
    }
    let nf = 0;
    j = 0;
    while j < n && j < XR_MN fuel XR_MN {
        if xr_pf[j] != 0 {
            nf = wadd(nf, 1);
        }
        j = j + 1;
    }
    if nf != 0 {
        return nf;
    }
    xr_par_merge(c, d, b, n, nk, r, mutant);
    // the serial segment, in order, on the merged state
    let m = xr_len(b);
    j = n;
    while j < m && j < XR_MN fuel XR_MN {
        xr_seq_tx(d, b, j, r);
        j = j + 1;
    }
    return 0;
}

// ---- the verifier and the builder ------------------------------------------------
// The verifier: the parallel result, or on any flag the sequential one.
// Returns the parallel model's flag count.
fn xr_verify(c: u64, d: u64, b: u64, nk: u64, r: u64, mutant: XrMut) -> u64 {
    let nf = xr_par_block(c, d, b, nk, r, mutant);
    if nf != 0 {
        xr_seq_block(c, d, b, r);
    }
    return nf;
}

// Keeps the transactions of block b whose keep flag xr_keep[j] is 1, in
// order: the new length.
var xr_keep: [u64; 64];

fn xr_compact(b: u64) -> u64 {
    let m = xr_len(b);
    let w = 0;
    let j = 0;
    while j < m && j < XR_MN fuel XR_MN {
        if xr_keep[j] == 1 {
            if w < j {
                xr_txcopy(b, w, b, j);
            }
            if w < XR_MN {
                w = w + 1;
            }
        }
        j = j + 1;
    }
    xr_setlen(b, w);
    return w;
}

// The builder: block bo from the candidates in block bm, hot transactions
// first (in their order), then the general ones. Flagged hot transactions
// go to block bd (deferred, XF_DEF + 1) until the parallel model flags
// none; those deferred twice already or invalid on their own fields, and
// the serial transactions the sequential run then finds invalid (they
// change nothing), are dropped. Uses state d
// and result slot r as scratch. Returns the transactions deferred.
var xr_bdrop: u64;                   // dropped by the last build

fn xr_build(c: u64, d: u64, bm: u64, bo: u64, bd: u64, nk: u64, r: u64, mutant: XrMut) -> u64 {
    let n = xr_len(bm);
    xr_setlen(bo, 0);
    xr_setlen(bd, 0);
    xr_bdrop = 0;
    let pass = 0;
    while pass < 2 fuel 2 {
        let j = 0;
        while j < n && j < XR_MN fuel XR_MN {
            let hot = xr_f(bm, j, XF_KIND) == XrKind.Hot;
            if hot == (pass == 0) {
                xr_append(bo, bm, j);
            }
            j = j + 1;
        }
        pass = pass + 1;
    }
    let nd = 0;
    let it = 0;
    while it <= XR_MN fuel 65 {
        it = it + 1;
        let nf = xr_par_block(c, d, bo, nk, r, mutant);
        if nf == 0 {
            break;
        }
        // keep the unflagged, defer or drop the flagged
        let m = xr_len(bo);
        let j = 0;
        while j < m && j < XR_MN fuel XR_MN {
            xr_keep[j] = 1;
            if xr_pf[j] != 0 {
                xr_keep[j] = 0;
                let dc = xr_f(bo, j, XF_DEF);
                if xr_pf[j] != XrWhy.Static && dc < 2 && xr_append(bd, bo, j) == 1 {
                    let nb = xr_len(bd);
                    if nb > 0 {
                        xr_fset(bd, nb - 1, XF_DEF, dc + 1);
                    }
                    nd = wadd(nd, 1);
                } else {
                    xr_bdrop = wadd(xr_bdrop, 1);
                }
            }
            j = j + 1;
        }
        xr_compact(bo);
    }
    // the serial segment's invalid transactions are dropped (an invalid
    // one in the parallel segment would be the model's fault: it stays,
    // for the caller's checks to find)
    xr_seq_block(c, d, bo, r);
    let seg = xr_segment(bo);
    let m = xr_len(bo);
    let j = 0;
    while j < m && j < XR_MN fuel XR_MN {
        xr_keep[j] = 1;
        if j >= seg && xr_res_v(r, j) == 0 {
            xr_keep[j] = 0;
            xr_bdrop = wadd(xr_bdrop, 1);
        }
        j = j + 1;
    }
    xr_compact(bo);
    return nd;
}

// ---- digest ------------------------------------------------------------------------
// FNV-1a over every cell of state s and the results of slot r.
fn xr_digest(s: u64, r: u64) -> u64 {
    if s >= XR_NS || r >= XR_NR {
        rt_fatal(XR_BAD);
        return 0;
    }
    let h = 14695981039346656037;
    let i = 0;
    while i < XR_TA fuel XR_TA {
        h = xr_mix(h, xr_bal[s * XR_TA + i]);
        i = i + 1;
    }
    i = 0;
    while i < XR_MT fuel 4 {
        h = xr_mix(h, xr_fm[s * XR_MT + i]);
        h = xr_mix(h, xr_cred[s * XR_MT + i]);
        i = i + 1;
    }
    i = 0;
    while i < XR_CT fuel XR_CT {
        h = xr_mix(h, xr_col[s * XR_CT + i]);
        i = i + 1;
    }
    i = 0;
    while i < XR_MH fuel XR_MH {
        h = xr_mix(h, xr_seen[s * XR_MH + i]);
        i = i + 1;
    }
    i = 0;
    while i < XR_MR fuel XR_MR {
        h = xr_mix(h, xr_ring[s * XR_MR + i]);
        h = xr_mix(h, xr_n2d[s * XR_MA + i]);
        i = i + 1;
    }
    h = xr_mix(h, xr_ptr[s]);
    let n = xr_res_n(r);
    h = xr_mix(h, n);
    let j = 0;
    while j < n && j < XR_MN fuel XR_MN {
        h = xr_mix(h, xr_res(r, j, 0));
        h = xr_mix(h, xr_res(r, j, 1));
        h = xr_mix(h, xr_res(r, j, 2));
        h = xr_mix(h, xr_res(r, j, 3));
        j = j + 1;
    }
    h = xr_mix(h, xr_rbloom[r]);
    h = xr_mix(h, xr_rgas[r]);
    return h;
}


// ---- footprinted general ops -------------------------------------------------
// General transactions that each call one op, beside the hot transfers,
// paid by their sender on its 2D nonce (XF_NONCE; no valid_before). The
// fields: XF_TTK the op's token, XF_AMT its amount (setSupplyCap: the new
// cap), XF_RCP the account it credits (mint's to, open's payee, a
// withdrawal's to), XF_HASH the channel or zone portal.
//
//   XrKind.Mint    TIP-20 mint(to, amount) by an issuer      tip20_core.tl mint
//   XrKind.Burn    burn(amount) of the issuer's own balance  tip20_core.tl burn
//   XrKind.SetCap  setSupplyCap(cap) by an issuer            tip20_core.tl set_supply_cap
//   XrKind.Role    setRole(issuer, XF_RCP, XF_AMT) by the token's admin
//                                                         precompiles/tip20_node.tl set_role
//   XrKind.Open    channel reserve open(payee, channel, deposit)
//                                       precompiles/tip20_channel_reserve.tl open
//   XrKind.ZDep    zone portal deposit(token, amount)         a Solidity proxy: no spec
//   XrKind.ZWd     the portal's sequencer pays a withdrawal   a Solidity proxy: no spec
//   XrKind.VDep    vault deposit(token, assets)               no spec
//   XrKind.VWd     vault redeem(token, shares)                no spec
//
// Their cells (xr_x, per state slot) and the class gen0 gives each (op,
// cell) pair, as docs/engine/xe_parallel.md "Footprint scheduling" lists
// with the generated functions they come from (node/pc_lg_tip20_core.tl
// tlg_tip20_core_fp_mint, _fp_burn, _fp_set_supply_cap; open's from gen0 on
// the channel reserve program): see xf_cells. The issuer role is the
// call's prelude (tip20_node's roles), read only; held is the channel
// program's name for the token's balances outside the reserve, so open
// moves the deposit from the payer's balance to the reserve's (XO_RSV).
// A channel's settled, deposit and close timer share one packed word in
// the node (tip20_channel_reserve_node.tl ch_settled, ch_deposit,
// ch_close_at), so its state is one exact cell here (XO_CHO open flag,
// XO_ESC escrow, XO_HEAD headroom move together).
const XK_N = 13;

const XR_MCH = 64;                   // channel ids
const XR_MZ = 4;                     // zone portals
const XR_HMAX = 1099511627776;       // 2^40: a channel's deposit at most (U96_MAX's stand-in)
const XR_CAPMAX = 1125899906842624;  // 2^50: a supply cap at most (max_u128's stand-in)
const XR_MULMAX = 2147483648;        // 2^31: vault share math operands (above: the op reverts)

// xr_x offsets.
const XO_SUP = 0;                    // [token] total_supply
const XO_CAP = 4;                    // [token] supply_cap
const XO_RSV = 8;                    // [token] the channel reserve's balance
const XO_VA = 12;                    // [token] the vault's assets
const XO_VS = 16;                    // [token] the vault's shares
const XO_ZQ = 20;                    // [portal] the deposit queue's hash chain (order)
const XO_ZW = 24;                    // [portal] the withdrawal queue's hash chain (order)
const XO_ZSQ = 28;                   // [portal] its sequencer account
const XO_ZBAL = 32;                  // [portal][token] the portal's balance
const XO_ZACT = 48;                  // [portal][token] deposits active
const XO_SCR = 64;                   // [account] channel storage credits
const XO_CHO = 128;                  // [channel] open
const XO_ESC = 192;                  // [channel] escrow (deposit - settled)
const XO_HEAD = 256;                 // [channel] headroom (HMAX - deposit)
const XO_OTX = 320;                  // [channel] opened_this_tx
const XO_ROLE = 384;                 // [token][account] the issuer role
const XO_VSH = 640;                  // [token][account] vault shares
const XO_ADM = 896;                  // [token] the account holding the issuer role's admin role

// Gas of an op's call beyond intrinsic, besides its balance SSTOREs
// (xr_gsst), and of a call that reverts.
const XG_MINT = 30000;
const XG_BURN = 25000;
const XG_CAP = 12000;
const XG_ROLE = 15000;
const XG_OPEN = 60000;
const XG_ZDEP = 40000;
const XG_ZWD = 35000;
const XG_VDEP = 45000;
const XG_VWD = 45000;
const XG_REV = 8000;

var xr_fdecl: u64;                   // 1: zone portal ops carry a declared footprint (else unknown)

fn xr_x_get(s: u64, o: u64) -> u64 {
    if s >= XR_NS || o >= XR_NX {
        rt_fatal(XR_BAD);
        return 0;
    }
    return xr_x[s * XR_NX + o];
}

fn xr_x_set(s: u64, o: u64, v: u64) -> u64 {
    if s >= XR_NS || o >= XR_NX {
        rt_fatal(XR_BAD);
        return 0;
    }
    xr_x[s * XR_NX + o] = v;
    return 0;
}

fn xr_o_ta(base: u64, t: u64, a: u64) -> u64 {
    if base >= XR_NX || t >= XR_MT || a >= XR_MA {
        rt_fatal(XR_BAD);
        return 0;
    }
    return base + t * XR_MA + a;
}

fn xr_o_zt(base: u64, z: u64, t: u64) -> u64 {
    if base >= XR_NX || z >= XR_MZ || t >= XR_MT {
        rt_fatal(XR_BAD);
        return 0;
    }
    return base + z * XR_MT + t;
}

// One balance SSTORE from old to new (warm slot, the T7 table): unchanged,
// 0 -> x, or any other change.
fn xr_gsst(old: u64, new: u64) -> u64 {
    if old == new {
        return XR_WARM;
    }
    if old == 0 {
        return XR_SET;
    }
    return XR_RESET;
}

// A debit of amt from a balance that covers it: xr_gsst(v, v - amt) for
// any v >= amt, without v.
fn xr_gdeb(amt: u64) -> u64 {
    if amt == 0 {
        return XR_WARM;
    }
    return XR_RESET;
}

// a * b / c rounded down, both operands below XR_MULMAX (else 0, and
// xr_g_ovf is set).
var xr_g_ovf: u64;

fn xr_muldiv(a: u64, b: u64, c: u64) -> u64 {
    if a >= XR_MULMAX || b >= XR_MULMAX || c == 0 {
        xr_g_ovf = 1;
        return 0;
    }
    return a * b / c;
}

// The account op j's log names besides its sender.
fn xr_gen_peer(b: u64, j: u64) -> u64 {
    let kind = XrKind(xr_f(b, j, XF_KIND));
    if kind == XrKind.Mint || kind == XrKind.Open || kind == XrKind.ZWd || kind == XrKind.Role {
        return xr_f(b, j, XF_RCP);
    }
    return xr_f(b, j, XF_SND);
}

// Whether op j of block b succeeds on state s, its fee charged: 1 and its
// gas in xr_g_gas, or 0 (the call reverts). xr_g_v: a vault's shares
// minted or assets paid.
var xr_g_gas: Gas;
var xr_g_v: u64;

fn xr_gen_eval(s: u64, b: u64, j: u64) -> u64 {
    let kind = XrKind(xr_f(b, j, XF_KIND));
    let snd = xr_f(b, j, XF_SND);
    let rcp = xr_f(b, j, XF_RCP);
    let t = xr_f(b, j, XF_TTK);
    let amt = xr_f(b, j, XF_AMT);
    let aux = xr_f(b, j, XF_HASH);
    xr_g_gas = 0;
    xr_g_v = 0;
    xr_g_ovf = 0;
    if snd >= XR_MA || rcp >= XR_MA || t >= XR_MT || amt > XR_CAPMAX || aux >= XR_MCH || xr_nt == 0 {
        rt_fatal(XR_BAD);
        return 0;
    }
    let bs = xr_bal_get(s, t, snd);
    if kind == XrKind.Mint {
        if xr_x_get(s, xr_o_ta(XO_ROLE, t, snd)) == 0 {
            return 0;                // Unauthorized
        }
        if xr_add(xr_x_get(s, XO_SUP + t), amt) > xr_x_get(s, XO_CAP + t) {
            return 0;                // SupplyCapExceeded
        }
        let br = xr_bal_get(s, t, rcp);
        xr_g_gas = xr_add(XG_MINT, xr_gsst(br, xr_add(br, amt)));
        return 1;
    }
    if kind == XrKind.Burn {
        if xr_x_get(s, xr_o_ta(XO_ROLE, t, snd)) == 0 || amt > bs {
            return 0;
        }
        xr_g_gas = xr_add(XG_BURN, xr_gsst(bs, xr_sub(bs, amt)));
        return 1;
    }
    if kind == XrKind.SetCap {
        if xr_x_get(s, xr_o_ta(XO_ROLE, t, snd)) == 0 || amt < xr_x_get(s, XO_SUP + t) || amt > XR_CAPMAX {
            return 0;                // InvalidSupplyCap, SupplyCapExceeded
        }
        xr_g_gas = XG_CAP;
        return 1;
    }
    if kind == XrKind.Open {
        if amt == 0 || amt > XR_HMAX || aux % xr_nt != t {
            return 0;                // ZeroDeposit, AbiDecodeError; another token's id
        }
        if xr_x_get(s, XO_CHO + aux) != 0 || xr_x_get(s, XO_OTX + aux) != 0 || amt > bs {
            return 0;                // ChannelAlreadyExists, InsufficientBalance
        }
        let g = xr_add(XG_OPEN, xr_gsst(bs, xr_sub(bs, amt)));
        if xr_x_get(s, XO_SCR + snd) > 0 {
            g = xr_add(g, XR_RESET);
        }
        xr_g_gas = g;
        return 1;
    }
    if kind == XrKind.ZDep {
        if aux >= XR_MZ || xr_x_get(s, xr_o_zt(XO_ZACT, aux % XR_MZ, t)) == 0 || amt > bs {
            return 0;
        }
        xr_g_gas = xr_add(XG_ZDEP, xr_gsst(bs, xr_sub(bs, amt)));
        return 1;
    }
    if kind == XrKind.ZWd {
        if aux >= XR_MZ || xr_x_get(s, XO_ZSQ + aux % XR_MZ) != snd || amt > xr_x_get(s, xr_o_zt(XO_ZBAL, aux % XR_MZ, t)) {
            return 0;
        }
        let br = xr_bal_get(s, t, rcp);
        xr_g_gas = xr_add(XG_ZWD, xr_gsst(br, xr_add(br, amt)));
        return 1;
    }
    if kind == XrKind.Role {
        if xr_x_get(s, XO_ADM + t) != snd {
            return 0;                // Unauthorized
        }
        xr_g_gas = XG_ROLE;
        return 1;
    }
    let va = xr_x_get(s, XO_VA + t);
    let vs = xr_x_get(s, XO_VS + t);
    let vh = xr_x_get(s, xr_o_ta(XO_VSH, t, snd));
    if kind == XrKind.VDep {
        let sh = xr_muldiv(amt, xr_add(vs, 1), xr_add(va, 1));
        if amt == 0 || amt > bs || xr_g_ovf == 1 || sh == 0 {
            return 0;
        }
        xr_g_v = sh;
        xr_g_gas = xr_add(xr_add(XG_VDEP, xr_gsst(bs, xr_sub(bs, amt))), xr_gsst(vh, xr_add(vh, sh)));
        return 1;
    }
    if kind == XrKind.VWd {
        let out = xr_muldiv(amt, xr_add(va, 1), xr_add(vs, 1));
        if amt == 0 || amt > vh || amt > vs || xr_g_ovf == 1 || out > va {
            return 0;
        }
        xr_g_v = out;
        xr_g_gas = xr_add(xr_add(XG_VWD, xr_gsst(vh, xr_sub(vh, amt))), xr_gsst(bs, xr_add(bs, out)));
        return 1;
    }
    rt_fatal(XR_BAD);
    return 0;
}

// Op j's effects on state s after xr_gen_eval passed on it. deb 1 also
// debits the sender's balance and credits XF_RCP's (the sequential run);
// the parallel merge passes 0, having applied every sender's debits from
// phase A and every credit owner shard by owner shard.
fn xr_gen_fx(s: u64, b: u64, j: u64, deb: u64) -> u64 {
    let kind = XrKind(xr_f(b, j, XF_KIND));
    let snd = xr_f(b, j, XF_SND);
    let rcp = xr_f(b, j, XF_RCP);
    let t = xr_f(b, j, XF_TTK);
    let amt = xr_f(b, j, XF_AMT);
    let aux = xr_f(b, j, XF_HASH);
    if snd >= XR_MA || rcp >= XR_MA || t >= XR_MT || aux >= XR_MCH {
        rt_fatal(XR_BAD);
        return 0;
    }
    let z = aux % XR_MZ;
    if deb == 1 && (kind == XrKind.Burn || kind == XrKind.Open || kind == XrKind.ZDep || kind == XrKind.VDep) {
        xr_bal_set(s, t, snd, xr_sub(xr_bal_get(s, t, snd), amt));
    }
    if kind == XrKind.Mint {
        xr_x_set(s, XO_SUP + t, xr_add(xr_x_get(s, XO_SUP + t), amt));
        if deb == 1 {
            xr_bal_set(s, t, rcp, xr_add(xr_bal_get(s, t, rcp), amt));
        }
    } else if kind == XrKind.Burn {
        xr_x_set(s, XO_SUP + t, xr_sub(xr_x_get(s, XO_SUP + t), amt));
    } else if kind == XrKind.SetCap {
        xr_x_set(s, XO_CAP + t, amt);
    } else if kind == XrKind.Role {
        xr_x_set(s, xr_o_ta(XO_ROLE, t, rcp), amt);
    } else if kind == XrKind.Open {
        xr_x_set(s, XO_RSV + t, xr_add(xr_x_get(s, XO_RSV + t), amt));
        xr_x_set(s, XO_CHO + aux, 1);
        xr_x_set(s, XO_ESC + aux, xr_add(xr_x_get(s, XO_ESC + aux), amt));
        xr_x_set(s, XO_HEAD + aux, xr_sub(XR_HMAX, amt));
        let sc = xr_x_get(s, XO_SCR + snd);
        if sc > 0 {
            xr_x_set(s, XO_SCR + snd, sc - 1);
        }
        xr_x_set(s, XO_OTX + aux, 1);
    } else if kind == XrKind.ZDep {
        let o = xr_o_zt(XO_ZBAL, z, t);
        xr_x_set(s, o, xr_add(xr_x_get(s, o), amt));
        xr_x_set(s, XO_ZQ + z, xr_mix(xr_mix(xr_mix(xr_x_get(s, XO_ZQ + z), snd), t), amt));
    } else if kind == XrKind.ZWd {
        let o = xr_o_zt(XO_ZBAL, z, t);
        xr_x_set(s, o, xr_sub(xr_x_get(s, o), amt));
        if deb == 1 {
            xr_bal_set(s, t, rcp, xr_add(xr_bal_get(s, t, rcp), amt));
        }
        xr_x_set(s, XO_ZW + z, xr_mix(xr_mix(xr_mix(xr_x_get(s, XO_ZW + z), rcp), t), amt));
    } else if kind == XrKind.VDep {
        let sh = xr_g_v;
        xr_x_set(s, XO_VA + t, xr_add(xr_x_get(s, XO_VA + t), amt));
        xr_x_set(s, XO_VS + t, xr_add(xr_x_get(s, XO_VS + t), sh));
        let o = xr_o_ta(XO_VSH, t, snd);
        xr_x_set(s, o, xr_add(xr_x_get(s, o), sh));
    } else if kind == XrKind.VWd {
        let out = xr_g_v;
        let o = xr_o_ta(XO_VSH, t, snd);
        xr_x_set(s, o, xr_sub(xr_x_get(s, o), amt));
        xr_x_set(s, XO_VS + t, xr_sub(xr_x_get(s, XO_VS + t), amt));
        xr_x_set(s, XO_VA + t, xr_sub(xr_x_get(s, XO_VA + t), out));
        xr_bal_set(s, t, snd, xr_add(xr_bal_get(s, t, snd), out));
    }
    return 0;
}

// Gas used and status of a general op's call from its outcome: ok 1 with
// gas g, or a revert; all of gl when it runs out. Sets xr_c_st and returns
// the gas used.
fn xr_gen_used(ok: u64, g: u64, gl: u64) -> u64 {
    if gl < XR_INTR {
        rt_fatal(XR_BAD);
        return 0;
    }
    let rem = gl - XR_INTR;
    xr_c_st = 0;
    if ok == 1 {
        if g <= rem {
            xr_c_st = 1;
            return xr_add(XR_INTR, g);
        }
        xr_s_oog = wadd(xr_s_oog, 1);
        return gl;
    }
    xr_s_rev = wadd(xr_s_rev, 1);
    if XG_REV <= rem {
        return XR_INTR + XG_REV;
    }
    return gl;
}

// General op j of block b on state s (xr_seq_tx's), its result in row j
// of slot r: the fee check, the 2D nonce, the precharge, the call, the
// refund and collected fees, as hd_aa runs a call.
fn xr_seq_gen(s: u64, b: u64, j: u64, r: u64) -> u64 {
    let snd = xr_f(b, j, XF_SND);
    let ftk = xr_f(b, j, XF_FTK);
    let gl = xr_f(b, j, XF_GL);
    let kind = xr_f(b, j, XF_KIND);
    if snd >= XR_MA || ftk >= XR_MT || kind >= XK_N {
        rt_fatal(XR_BAD);
        return 0;
    }
    xr_last_mark = 0;
    let inv = xr_static_pre(b, j);
    if inv != 0 {
        xr_res_set(r, j, 0, 0, 0, xr_res_gas(r, 0), inv);
        return 0;
    }
    let price = xr_price(b, j);
    let maxw = xr_spend(gl, xr_f(b, j, XF_MAXF));
    let coll = xr_spend(gl, price);
    let pb = xr_bal_get(s, ftk, snd);
    if pb < maxw {
        xr_res_set(r, j, 0, 0, 0, xr_res_gas(r, 0), 31);
        return 0;
    }
    let nn = xr_n2d_get(s, snd);
    if nn != xr_f(b, j, XF_NONCE) {
        xr_res_set(r, j, 0, 0, 0, xr_res_gas(r, 0), 18);
        return 0;
    }
    xr_n2d_set(s, snd, xr_add(nn, 1));
    xr_bal_set(s, ftk, snd, xr_sub(pb, coll));
    xr_fm_set(s, ftk, xr_add(xr_fm_get(s, ftk), coll));
    let ok = xr_gen_eval(s, b, j);
    let used = xr_gen_used(ok, xr_g_gas, gl);
    let st = xr_c_st;
    if st == 1 {
        xr_gen_fx(s, b, j, 1);
        xr_res_bloom(r, xr_bit(XR_MT + kind, snd, xr_gen_peer(b, j)));
    }
    let actual = xr_spend(used, price);
    let rf = xr_sub(coll, actual);
    if rf != 0 {
        let fmb = xr_fm_get(s, ftk);
        if fmb >= rf {
            xr_fm_set(s, ftk, fmb - rf);
        }
        xr_bal_set(s, ftk, snd, xr_add(xr_bal_get(s, ftk, snd), rf));
    }
    if actual != 0 {
        xr_col_add(s, xr_cb, ftk, actual);
    }
    xr_res_bloom(r, xr_bit(ftk, snd, XR_MA));
    xr_res_set(r, j, 1, st, used, xr_res_gas(r, used), 0);
    return used;
}

// xr_digest with the general ops' cells.
fn xr_fdigest(s: u64, r: u64) -> u64 {
    let h = xr_digest(s, r);
    let i = 0;
    while i < XR_NX fuel XR_NX {
        h = xr_mix(h, xr_x_get(s, i));
        i = i + 1;
    }
    return h;
}

// ---- the footprint scheduler ------------------------------------------------------
// xr_fp_block(c, d, b, n, nk, r, mutant): block b whose first n positions
// are its parallel segment, hot transactions and general ops in any mix,
// on committed state c with nk shards. Each segment position gets its
// cells (xf_cells: the generated footprint of its op, the fee and nonce
// cells every transaction has) with a mode; an op without a known
// footprint is flagged. A pair of positions sharing a cell conflicts
// unless both only read it, both change it additively, or one reads it
// under a monotone window (a require's bound) and the other changes it
// additively: then the window is proven on a conservative bound. Phase A
// runs every sender's positions in block order on its shard against the
// committed balance less its own earlier debits (as xr_par_block); the
// leader then proves the windows of cells no account owns (total supply,
// a portal's balance) on every in-segment change at once, and the zero
// rules. A flag anywhere and the verifier runs the block serially; with
// none, the merge applies every change as a delta, every exact cell from
// its one writer, then the serial positions run in order.

// Cell modes.
const XM_R = 1;                      // read
const XM_A = 2;                      // changed by += and -= only (additive)
const XM_X = 4;                      // exact: written by =, or read as a value
const XM_O = 8;                      // order: a queue, a serialization point
const XM_WL = 16;                    // a require needs it at least something
const XM_WU = 32;                    // a require needs it at most something

// Cell ids: xr_x offsets below XR_NX, then these.
const XC_BAL = 4096;                 // + token * XR_MA + account
const XC_N2D = 8192;                 // + account
const XC_FM = 8448;                  // + token
const XC_COL = 8512;                 // + coinbase * XR_MT + token
const XC_CRED = 8576;                // + token

// Flags of general positions (xr_pf; the hot ones keep XR_F_*).
// The scheduler's reasons are XrWhy.GStat .. XrWhy.GUnk; XR_FG_N is one past them.
const XR_FG_N = 19;

// Mutants of the scheduler (tests/xe_fprop.run: each must fail).
enum XrFMut {
    None, // no mutant
    Order, // order cells conflict with nothing
    Win, // windows checked on committed values alone
    ReadW, // a cell another position writes counts as read only
    Exact, // exact cells conflict with nothing
    Zero, // no zero rule for the balances general ops credit
}

const XF_MC = 16;                    // cells per position
var xf_cid: [u64; 1024];             // [position][cell]
var xf_cm: [u64; 1024];
var xf_cn: [u64; 64];
var xf_pend: [u64; 64];              // 1: the leader decides the op's outcome
var xf_up: [u64; 4];                 // [token] the segment's mint amounts
var xf_dn: [u64; 4];                 // [token] the segment's burn amounts
var xf_zdn: [u64; 16];               // [portal][token] the segment's withdrawals
var xf_hot: u64;                     // hot positions in the last segment

fn xf_add(p: u64, id: u64, m: u64) -> u64 {
    if p >= XR_MN {
        rt_fatal(XR_BAD);
        return 0;
    }
    let n = xf_cn[p];
    if n >= XF_MC {
        rt_fatal(XR_BAD);
        return 0;
    }
    xf_cid[p * XF_MC + n] = id;
    xf_cm[p * XF_MC + n] = m;
    xf_cn[p] = n + 1;
    return 0;
}

fn xf_bal(t: u64, a: u64) -> u64 {
    if t >= XR_MT || a >= XR_MA {
        rt_fatal(XR_BAD);
        return 0;
    }
    return XC_BAL + t * XR_MA + a;
}

// Position p's cells: 1, or 0 when its op has no known footprint (a vault,
// a zone portal unless xr_fdecl, a sponsored or 2D-nonce transfer, which
// the hot shape refused).
fn xf_cells(b: u64, p: u64) -> u64 {
    let kind = XrKind(xr_f(b, p, XF_KIND));
    let snd = xr_f(b, p, XF_SND);
    let rcp = xr_f(b, p, XF_RCP);
    let ftk = xr_f(b, p, XF_FTK);
    let t = xr_f(b, p, XF_TTK);
    let aux = xr_f(b, p, XF_HASH);
    if p >= XR_MN || snd >= XR_MA || rcp >= XR_MA || ftk >= XR_MT || t >= XR_MT || xr_cb >= XR_MC {
        rt_fatal(XR_BAD);
        return 0;
    }
    xf_cn[p] = 0;
    let fm = XC_FM + ftk;
    let col = XC_COL + xr_cb * XR_MT + ftk;
    if kind == XrKind.Hot {
        xf_add(p, xf_bal(ftk, snd), XM_A | XM_WL);
        xf_add(p, xf_bal(t, snd), XM_A | XM_WL);
        xf_add(p, xf_bal(t, rcp), XM_A);
        xf_add(p, fm, XM_A);
        xf_add(p, col, XM_A);
        xf_add(p, XC_CRED + t, XM_R);
        return 1;
    }
    if kind < XrKind.Mint || kind >= XrKind.VDep {
        return 0;
    }
    if (kind == XrKind.ZDep || kind == XrKind.ZWd) && xr_fdecl == 0 {
        return 0;
    }
    // the fee and the nonce
    xf_add(p, xf_bal(ftk, snd), XM_A | XM_WL);
    xf_add(p, fm, XM_A);
    xf_add(p, col, XM_A);
    xf_add(p, XC_N2D + snd, XM_X);
    let ch = aux % XR_MCH;
    let z = aux % XR_MZ;
    if kind == XrKind.Mint {
        // tlg_tip20_core_fp_mint: total_supply add+upper, supply_cap
        // read+lower, balance[to] add
        xf_add(p, xr_o_ta(XO_ROLE, t, snd), XM_R);
        xf_add(p, XO_SUP + t, XM_A | XM_WU);
        xf_add(p, XO_CAP + t, XM_R | XM_WL);
        xf_add(p, xf_bal(t, rcp), XM_A);
    } else if kind == XrKind.Burn {
        // tlg_tip20_core_fp_burn: balance[from] add+lower, total_supply add
        xf_add(p, xr_o_ta(XO_ROLE, t, snd), XM_R);
        xf_add(p, xf_bal(t, snd), XM_A | XM_WL);
        xf_add(p, XO_SUP + t, XM_A);
    } else if kind == XrKind.SetCap {
        // tlg_tip20_core_fp_set_supply_cap: total_supply read+upper,
        // supply_cap exact
        xf_add(p, xr_o_ta(XO_ROLE, t, snd), XM_R);
        xf_add(p, XO_SUP + t, XM_R | XM_WU);
        xf_add(p, XO_CAP + t, XM_X);
    } else if kind == XrKind.Role {
        // tlg_tip20_node_fp_set_role (depth 1): role_admins[role] read,
        // roles[account][role] exact; the depth-1 key roles[sender][admin]
        // is read too, its admin role resolved on the committed
        // role_admins, which no op here writes
        xf_add(p, XO_ADM + t, XM_R);
        xf_add(p, xr_o_ta(XO_ROLE, t, rcp), XM_X);
    } else if kind == XrKind.Open {
        // open: balance[sender] add+lower, reserve_balance add, ch_open,
        // headroom, opened_this_tx and storage_credits[sender] exact (escrow
        // add in the program; one packed word with the channel's state in
        // the node)
        xf_add(p, xf_bal(t, snd), XM_A | XM_WL);
        xf_add(p, XO_RSV + t, XM_A);
        xf_add(p, XO_CHO + ch, XM_X);
        xf_add(p, XO_OTX + ch, XM_X);
        xf_add(p, XO_SCR + snd, XM_X);
    } else if kind == XrKind.ZDep {
        // declared: the token's deposits flag read, the sender's balance
        // add+lower, the portal's balance add, the deposit queue order
        xf_add(p, xr_o_zt(XO_ZACT, z, t), XM_R);
        xf_add(p, xf_bal(t, snd), XM_A | XM_WL);
        xf_add(p, xr_o_zt(XO_ZBAL, z, t), XM_A);
        xf_add(p, XO_ZQ + z, XM_O);
    } else {
        // declared: the sequencer read, the portal's balance add+lower,
        // balance[to] add, the withdrawal queue order
        xf_add(p, XO_ZSQ + z, XM_R);
        xf_add(p, xr_o_zt(XO_ZBAL, z, t), XM_A | XM_WL);
        xf_add(p, xf_bal(t, rcp), XM_A);
        xf_add(p, XO_ZW + z, XM_O);
    }
    return 1;
}

// The conflict between modes mi and mj on one cell: 0, or the flag.
fn xf_conf(mi: u64, mj: u64, mutant: XrFMut) -> u64 {
    let w = XM_A | XM_X | XM_O;
    let wi = (mi & w) != 0;
    let wj = (mj & w) != 0;
    if wi == 0 && wj == 0 {
        return 0;
    }
    if ((mi | mj) & XM_O) != 0 {
        if mutant == XrFMut.Order {
            return 0;
        }
        return XrWhy.GOrder;
    }
    if wi == 0 || wj == 0 {
        let rd = mi;
        let wr = mj;
        if wi == 1 {
            rd = mj;
            wr = mi;
        }
        if (rd & (XM_WL | XM_WU)) != 0 && (wr & XM_X) == 0 {
            return 0;                // a window over additive changes: proven below
        }
        if mutant == XrFMut.ReadW {
            return 0;
        }
        return XrWhy.GReadW;
    }
    if ((mi | mj) & XM_X) != 0 {
        if mutant == XrFMut.Exact {
            return 0;
        }
        return XrWhy.GExact;
    }
    return 0;
}

// Flags the general position of each conflicting pair (the later one when
// both are general).
fn xf_conflicts(b: u64, n: u64, mutant: XrFMut) -> u64 {
    let j = 0;
    while j < n && j < XR_MN fuel XR_MN {
        let i = 0;
        while i < j fuel XR_MN {
            let gj = xr_f(b, j, XF_KIND) != XrKind.Hot;
            let gi = xr_f(b, i, XF_KIND) != XrKind.Hot;
            if gi == 1 || gj == 1 {
                let q = 0;
                while q < xf_cn[j] && q < XF_MC fuel XF_MC {
                    let e = 0;
                    while e < xf_cn[i] && e < XF_MC fuel XF_MC {
                        if xf_cid[i * XF_MC + e] == xf_cid[j * XF_MC + q] {
                            let f = xf_conf(xf_cm[i * XF_MC + e], xf_cm[j * XF_MC + q], mutant);
                            if f != 0 {
                                if gj == 1 {
                                    xr_pflag(j, f);
                                } else {
                                    xr_pflag(i, f);
                                }
                            }
                        }
                        e = e + 1;
                    }
                    q = q + 1;
                }
            }
            i = i + 1;
        }
        j = j + 1;
    }
    return 0;
}

// Position j's outcome: ok 1 with gas g, or a revert.
fn xf_fin(b: u64, j: u64, ok: u64, g: u64) -> u64 {
    if j >= XR_MN {
        rt_fatal(XR_BAD);
        return 0;
    }
    let used = xr_gen_used(ok, g, xr_f(b, j, XF_GL));
    xr_ast[j] = xr_c_st;
    xr_agas[j] = used;
    xr_aact[j] = xr_spend(used, xr_price(b, j));
    xr_amint[j] = 0;
    xr_aburn[j] = 0;
    return xr_c_st;
}

// Phase A for general position j, its sender owned by shard k: the static
// checks, the nonce, the fee check and its own debits against committed
// less the shard's earlier debits of its account. Mint, setSupplyCap and a
// withdrawal wait for the leader (their windows are on cells no account
// owns).
fn xf_par_gen(c: u64, b: u64, j: u64, k: u64, mutant: XrFMut) -> u64 {
    let kind = XrKind(xr_f(b, j, XF_KIND));
    let snd = xr_f(b, j, XF_SND);
    let ftk = xr_f(b, j, XF_FTK);
    let t = xr_f(b, j, XF_TTK);
    let amt = xr_f(b, j, XF_AMT);
    let gl = xr_f(b, j, XF_GL);
    let aux = xr_f(b, j, XF_HASH);
    if j >= XR_MN || snd >= XR_MA || ftk >= XR_MT || t >= XR_MT || aux >= XR_MCH || xr_nt == 0 || amt > XR_CAPMAX {
        rt_fatal(XR_BAD);
        return 0;
    }
    xf_pend[j] = 0;
    if xr_static_pre(b, j) != 0 || xr_n2d_get(c, snd) != xr_f(b, j, XF_NONCE) {
        xr_pflag(j, XrWhy.GStat);
        return 0;
    }
    let price = xr_price(b, j);
    let maxw = xr_spend(gl, xr_f(b, j, XF_MAXF));
    let coll = xr_spend(gl, price);
    let lf = xr_bal_get(c, ftk, snd);
    if mutant != XrFMut.Win {
        lf = xr_bound(lf, xr_dk_get(k, ftk, snd));
    }
    if lf < maxw {
        xr_pflag(j, XrWhy.GFee);
        return 0;
    }
    let of = xr_bal_get(c, t, snd);
    if mutant != XrFMut.Win {
        of = xr_bound(of, xr_dk_get(k, t, snd));
    }
    let cf = of;
    if t == ftk {
        cf = xr_sub(of, coll);       // of >= maxw >= coll when the tokens match
    }
    xr_acoll[j] = coll;
    xr_dk_add(k, ftk, snd, coll);
    if kind == XrKind.Mint || kind == XrKind.SetCap || kind == XrKind.ZWd {
        xf_pend[j] = 1;
        return 0;
    }
    let ok = 0;
    let g = 0;
    if kind == XrKind.Burn {
        if xr_x_get(c, xr_o_ta(XO_ROLE, t, snd)) != 0 {
            if amt > cf {
                xr_pflag(j, XrWhy.GWin);
                return 0;
            }
            ok = 1;
            g = xr_add(XG_BURN, xr_gdeb(amt));
        }
    } else if kind == XrKind.Open {
        if amt != 0 && amt <= XR_HMAX && aux % xr_nt == t && xr_x_get(c, XO_CHO + aux) == 0 && xr_x_get(c, XO_OTX + aux) == 0 {
            if amt > cf {
                xr_pflag(j, XrWhy.GWin);
                return 0;
            }
            ok = 1;
            g = xr_add(XG_OPEN, xr_gdeb(amt));
            if xr_x_get(c, XO_SCR + snd) > 0 {
                g = xr_add(g, XR_RESET);
            }
        }
    } else if kind == XrKind.Role {
        if xr_x_get(c, XO_ADM + t) == snd {
            ok = 1;
            g = XG_ROLE;
        }
    } else if kind == XrKind.ZDep {
        if aux < XR_MZ && xr_x_get(c, xr_o_zt(XO_ZACT, aux % XR_MZ, t)) == 1 {
            if amt > cf {
                xr_pflag(j, XrWhy.GWin);
                return 0;
            }
            ok = 1;
            g = xr_add(XG_ZDEP, xr_gdeb(amt));
        }
    } else {
        xr_pflag(j, XrWhy.GUnk);
        return 0;
    }
    // burn, open and a deposit debit the sender; setRole debits nothing
    if xf_fin(b, j, ok, g) == 1 && kind != XrKind.Role {
        xr_dk_add(k, t, snd, amt);
    }
    return 0;
}

// The leader's part: the windows on total supply and portal balances
// against every change the segment makes to them, the outcomes of mint,
// setSupplyCap and withdrawals, then the zero rules (hot recipients as
// xr_par_block; the balances general ops credit likewise).
fn xf_leader(c: u64, b: u64, n: u64, nk: u64, mutant: XrFMut) -> u64 {
    let i = 0;
    while i < 16 fuel 16 {
        if i < XR_MT {
            xf_up[i] = 0;
            xf_dn[i] = 0;
        }
        xf_zdn[i] = 0;
        i = i + 1;
    }
    let j = 0;
    while j < n && j < XR_MN fuel XR_MN {
        let kind = XrKind(xr_f(b, j, XF_KIND));
        let t = xr_f(b, j, XF_TTK);
        let amt = xr_f(b, j, XF_AMT);
        let aux = xr_f(b, j, XF_HASH);
        if t >= XR_MT || amt > XR_CAPMAX {
            rt_fatal(XR_BAD);
            return 0;
        }
        if kind == XrKind.Mint {
            xf_up[t] = xr_add(xf_up[t], amt);
        } else if kind == XrKind.Burn {
            xf_dn[t] = xr_add(xf_dn[t], amt);
        } else if kind == XrKind.ZWd {
            let o = (aux % XR_MZ) * XR_MT + t;
            xf_zdn[o] = xr_add(xf_zdn[o], amt);
        }
        j = j + 1;
    }
    j = 0;
    while j < n && j < XR_MN fuel XR_MN {
        if xf_pend[j] == 1 && xr_pget(j) == 0 {
            let kind = XrKind(xr_f(b, j, XF_KIND));
            let snd = xr_f(b, j, XF_SND);
            let rcp = xr_f(b, j, XF_RCP);
            let t = xr_f(b, j, XF_TTK);
            let amt = xr_f(b, j, XF_AMT);
            let aux = xr_f(b, j, XF_HASH);
            if snd >= XR_MA || rcp >= XR_MA || t >= XR_MT || amt > XR_CAPMAX {
                rt_fatal(XR_BAD);
                return 0;
            }
            let sup = xr_x_get(c, XO_SUP + t);
            let br = xr_bal_get(c, t, rcp);
            let role = xr_x_get(c, xr_o_ta(XO_ROLE, t, snd));
            if kind == XrKind.Mint {
                // the cap holds over every mint in the segment, in any order
                let hi = xr_add(sup, xf_up[t]);
                if mutant == XrFMut.Win {
                    hi = xr_add(sup, amt);
                }
                if role == 0 {
                    xf_fin(b, j, 0, 0);
                } else if hi <= xr_x_get(c, XO_CAP + t) {
                    xf_fin(b, j, 1, xr_add(XG_MINT, xr_gsst(br, xr_add(br, amt))));
                } else {
                    xr_pflag(j, XrWhy.GWin);
                }
            } else if kind == XrKind.SetCap {
                // cap >= supply whatever the segment's mints and burns do
                let hi = xr_add(sup, xf_up[t]);
                let lo = 0;
                let dn = xf_dn[t];
                if sup > dn {
                    lo = sup - dn;
                }
                if mutant == XrFMut.Win {
                    hi = sup;
                    lo = sup;
                }
                if role == 0 || amt > XR_CAPMAX {
                    xf_fin(b, j, 0, 0);
                } else if hi <= amt {
                    xf_fin(b, j, 1, XG_CAP);
                } else if lo > amt {
                    xf_fin(b, j, 0, 0);
                } else {
                    xr_pflag(j, XrWhy.GWin);
                }
            } else {
                // the portal covers every withdrawal of the segment
                let z = aux % XR_MZ;
                let need = xf_zdn[z * XR_MT + t];
                if mutant == XrFMut.Win {
                    need = amt;
                }
                if aux >= XR_MZ || xr_x_get(c, XO_ZSQ + z) != snd {
                    xf_fin(b, j, 0, 0);
                } else if need <= xr_x_get(c, xr_o_zt(XO_ZBAL, z, t)) {
                    xf_fin(b, j, 1, xr_add(XG_ZWD, xr_gsst(br, xr_add(br, amt))));
                } else {
                    xr_pflag(j, XrWhy.GWin);
                }
            }
        }
        j = j + 1;
    }
    // zero rules: a credited balance stays above every debit of it in the
    // segment, so it is nonzero in both executions
    j = 0;
    while j < n && j < XR_MN fuel XR_MN {
        let kind = XrKind(xr_f(b, j, XF_KIND));
        let rcp = xr_f(b, j, XF_RCP);
        let t = xr_f(b, j, XF_TTK);
        let amt = xr_f(b, j, XF_AMT);
        if xr_pget(j) == 0 && amt != 0 {
            if kind == XrKind.Hot && rcp != xr_f(b, j, XF_SND) {
                if xr_bal_get(c, t, rcp) <= xr_dtot(nk, t, rcp) {
                    xr_pflag(j, XrWhy.ZRcp);
                }
            } else if (kind == XrKind.Mint || kind == XrKind.ZWd) && xr_ast[j] == 1 && mutant != XrFMut.Zero {
                if xr_bal_get(c, t, rcp) <= xr_dtot(nk, t, rcp) {
                    xr_pflag(j, XrWhy.GZero);
                }
            }
        }
        j = j + 1;
    }
    return 0;
}

// The plan of the segment's hot positions: the k-th marks ring slot
// (ptr + k) mod the ring's size, and xr_par_plan's in-segment conflicts.
fn xf_plan(c: u64, b: u64, n: u64) -> u64 {
    if xr_rs == 0 || xr_rs > XR_MR || n > XR_MN {
        rt_fatal(XR_BAD);
        return 0;
    }
    let p = xr_ptr_get(c);
    if p >= xr_rs {
        rt_fatal(XR_BAD);
        return 0;
    }
    let j = 0;
    while j < XR_MN fuel XR_MN {
        xr_pf[j] = 0;
        xr_pslot[j] = 0;
        xr_pold[j] = 0;
        xr_ast[j] = 0;
        xr_agas[j] = 0;
        xr_acoll[j] = 0;
        xr_aact[j] = 0;
        xr_amint[j] = 0;
        xr_aburn[j] = 0;
        xf_pend[j] = 0;
        xf_cn[j] = 0;
        j = j + 1;
    }
    let q = p;
    let nh = 0;
    j = 0;
    while j < n && j < XR_MN fuel XR_MN {
        if xr_f(b, j, XF_KIND) == XrKind.Hot {
            xr_pslot[j] = q;
            xr_pold[j] = xr_ring_get(c, q);
            q = q + 1;
            if q >= xr_rs {
                q = 0;
            }
            if nh >= xr_rs {
                xr_pflag(j, XrWhy.Wrap);
            }
            nh = wadd(nh, 1);
            let h = xr_f(b, j, XF_HASH);
            let old = xr_pold[j];
            let i = 0;
            while i < j fuel XR_MN {
                if xr_f(b, i, XF_KIND) == XrKind.Hot {
                    let hi = xr_f(b, i, XF_HASH);
                    if hi == h {
                        xr_pflag(j, XrWhy.Dup);
                    }
                    if old != 0 && hi == old {
                        xr_pflag(j, XrWhy.Evict);
                    }
                }
                i = i + 1;
            }
        }
        j = j + 1;
    }
    xf_hot = nh;
    return 0;
}

// The merge (xr_par_merge's, with general positions): balances less their
// debits plus every credit and refund, owner shard by owner shard in
// reverse; the general ops' changes to cells no account owns, in reverse
// block order (additive cells: any order; exact and order cells: one
// writer each); fees; the hot positions' nonce writes; receipts.
fn xf_merge(c: u64, d: u64, b: u64, n: u64, nk: u64, r: u64) -> u64 {
    if nk == 0 || nk > XR_MK || n > XR_MN || xr_rs == 0 || xr_rs > XR_MR {
        rt_fatal(XR_BAD);
        return 0;
    }
    xr_copy(d, c);
    xr_res_begin(r, xr_len(b));
    let kk = nk;
    while kk > 0 fuel XR_MK {
        let k = kk - 1;
        let t = 0;
        while t < XR_MT fuel XR_MT {
            let a = 0;
            while a < XR_MA fuel XR_MA {
                if a % nk == k {
                    let v = xr_bal_get(d, t, a);
                    let dd = xr_dk_get(k, t, a);
                    let nv = 0;
                    if dd > v {
                        xr_merr = wadd(xr_merr, 1);
                    } else {
                        nv = v - dd;
                    }
                    xr_bal_set(d, t, a, nv);
                }
                a = a + 1;
            }
            t = t + 1;
        }
        let j = 0;
        while j < n && j < XR_MN fuel XR_MN {
            let kind = XrKind(xr_f(b, j, XF_KIND));
            let rcp = xr_f(b, j, XF_RCP);
            let snd = xr_f(b, j, XF_SND);
            let ttk = xr_f(b, j, XF_TTK);
            let ftk = xr_f(b, j, XF_FTK);
            let credit = kind == XrKind.Hot || kind == XrKind.Mint || kind == XrKind.ZWd;
            if credit && xr_ast[j] == 1 && rcp % nk == k {
                xr_bal_set(d, ttk, rcp, xr_add(xr_bal_get(d, ttk, rcp), xr_f(b, j, XF_AMT)));
            }
            if snd % nk == k {
                let rf = xr_sub(xr_acoll[j], xr_aact[j]);
                xr_bal_set(d, ftk, snd, xr_add(xr_bal_get(d, ftk, snd), rf));
            }
            j = j + 1;
        }
        kk = kk - 1;
    }
    // the general ops' other cells, last position first
    let jj = n;
    while jj > 0 fuel XR_MN {
        let j = jj - 1;
        let kind = XrKind(xr_f(b, j, XF_KIND));
        if kind != XrKind.Hot {
            let snd = xr_f(b, j, XF_SND);
            xr_n2d_set(d, snd, xr_add(xr_n2d_get(d, snd), 1));
            if xr_ast[j] == 1 {
                xr_gen_fx(d, b, j, 0);
            }
        }
        jj = jj - 1;
    }
    // fees
    let j = 0;
    while j < n && j < XR_MN fuel XR_MN {
        let ftk = xr_f(b, j, XF_FTK);
        let ttk = xr_f(b, j, XF_TTK);
        let act = xr_aact[j];
        xr_fm_set(d, ftk, xr_add(xr_fm_get(d, ftk), act));
        if act != 0 {
            xr_col_add(d, xr_cb, ftk, act);
        }
        let cr = xr_add(xr_cred_get(d, ttk), xr_amint[j]);
        let bu = xr_aburn[j];
        let nc = 0;
        if bu > cr {
            xr_merr = wadd(xr_merr, 1);
        } else {
            nc = cr - bu;
        }
        xr_cred_set(d, ttk, nc);
        j = j + 1;
    }
    // the hot positions' nonces: every eviction, then every insert
    let pass = 0;
    while pass < 2 fuel 2 {
        j = 0;
        while j < n && j < XR_MN fuel XR_MN {
            if xr_f(b, j, XF_KIND) == XrKind.Hot {
                if pass == 1 {
                    let h = xr_f(b, j, XF_HASH);
                    xr_seen_set(d, h, xr_f(b, j, XF_VB));
                    xr_ring_set(d, xr_pslot[j], h);
                } else if xr_pold[j] != 0 {
                    xr_seen_set(d, xr_pold[j], 0);
                }
            }
            j = j + 1;
        }
        pass = pass + 1;
    }
    xr_ptr_set(d, xr_add(xr_ptr_get(c), xf_hot) % xr_rs);
    // receipts
    j = 0;
    while j < n && j < XR_MN fuel XR_MN {
        let g = xr_agas[j];
        xr_res_set(r, j, 1, xr_ast[j], g, xr_res_gas(r, g), 0);
        let snd = xr_f(b, j, XF_SND);
        let kind = XrKind(xr_f(b, j, XF_KIND));
        if xr_ast[j] == 1 {
            if kind == XrKind.Hot {
                xr_res_bloom(r, xr_bit(xr_f(b, j, XF_TTK), snd, xr_f(b, j, XF_RCP)));
            } else {
                xr_res_bloom(r, xr_bit(wadd(XR_MT, kind), snd, xr_gen_peer(b, j)));
            }
        }
        xr_res_bloom(r, xr_bit(xr_f(b, j, XF_FTK), snd, XR_MA));
        j = j + 1;
    }
    return 0;
}

// Block b on committed state c, its first n positions the parallel
// segment, with nk shards: the merged state in d and results in slot r, or
// the number of flagged positions (xr_pf holds each one's reason).
fn xr_fp_block(c: u64, d: u64, b: u64, n: u64, nk: u64, r: u64, mutant: XrFMut) -> u64 {
    if n > xr_len(b) || nk == 0 || nk > XR_MK {
        rt_fatal(XR_BAD);
        return 0;
    }
    xr_pn = n;
    xf_plan(c, b, n);
    let j = 0;
    while j < n && j < XR_MN fuel XR_MN {
        if xf_cells(b, j) == 0 {
            xr_pflag(j, XrWhy.GUnk);
        }
        j = j + 1;
    }
    xf_conflicts(b, n, mutant);
    // phase A: each shard its senders' positions in block order
    let k = 0;
    while k < nk && k < XR_MK fuel XR_MK {
        let i = 0;
        while i < XR_TA fuel XR_TA {
            xr_dk[k * XR_TA + i] = 0;
            i = i + 1;
        }
        j = 0;
        while j < n && j < XR_MN fuel XR_MN {
            let snd = xr_f(b, j, XF_SND);
            let kind = XrKind(xr_f(b, j, XF_KIND));
            if snd % nk == k {
                if kind == XrKind.Hot {
                    xr_par_tx(c, b, j, k, XrMut.None);
                } else if xr_pget(j) != XrWhy.GUnk {
                    xf_par_gen(c, b, j, k, mutant);
                }
            }
            j = j + 1;
        }
        k = k + 1;
    }
    xf_leader(c, b, n, nk, mutant);
    let nf = 0;
    j = 0;
    while j < n && j < XR_MN fuel XR_MN {
        if xr_pf[j] != 0 {
            nf = wadd(nf, 1);
        }
        j = j + 1;
    }
    if nf != 0 {
        return nf;
    }
    xf_merge(c, d, b, n, nk, r);
    let m = xr_len(b);
    j = n;
    while j < m && j < XR_MN fuel XR_MN {
        xr_seq_tx(d, b, j, r);
        j = j + 1;
    }
    return 0;
}

// The leading positions of block b that could be in a footprint segment:
// hot transactions and ops with a known footprint.
fn xr_fp_prefix(b: u64) -> u64 {
    let n = xr_len(b);
    let j = 0;
    while j < n && j < XR_MN fuel XR_MN {
        if xf_cells(b, j) == 0 {
            return j;
        }
        j = j + 1;
    }
    return j;
}

// The footprint builder: block bo from the candidates in block bm, the
// segment first (hot transactions and the general ops with a known
// footprint, in candidate order), then the general ops kept serial (in
// candidate order). Each round runs xr_fp_block: a flagged hot transaction
// is deferred to bd (or dropped, as xr_build does), a flagged general op
// moves to the serial part (xf_why counts each by its flag). Then the
// serial part's invalid transactions are dropped. Uses state d and slot r
// as scratch. Returns the segment's length.
var xf_src: [u64; 64];               // bo position -> bm index
var xf_out: [u64; 64];               // [bm index] 1 deferred or dropped, 2 serial
var xf_why: [u64; 32];               // general ops kept serial, by flag
var xf_seg: u64;                     // the last build's segment length
var xf_bdef: u64;                    // the last build's deferrals
var xf_bdrop: u64;                   // and drops

fn xf_form(bm: u64, bo: u64) -> u64 {
    let n = xr_len(bm);
    xr_setlen(bo, 0);
    let seg = 0;
    let pass = 0;
    while pass < 2 fuel 2 {
        let j = 0;
        while j < n && j < XR_MN fuel XR_MN {
            let o = xf_out[j];
            let want = 0;
            if pass == 0 && o == 0 {
                want = 1;
            }
            if pass == 1 && o == 2 {
                want = 1;
            }
            if want == 1 {
                let p = xr_len(bo);
                if xr_append(bo, bm, j) == 1 && p < XR_MN {
                    xf_src[p] = j;
                    if pass == 0 {
                        seg = wadd(seg, 1);
                    }
                }
            }
            j = j + 1;
        }
        pass = pass + 1;
    }
    return seg;
}

fn xr_fp_build(c: u64, d: u64, bm: u64, bo: u64, bd: u64, nk: u64, r: u64, mutant: XrFMut) -> u64 {
    let n = xr_len(bm);
    xr_setlen(bd, 0);
    xf_bdef = 0;
    xf_bdrop = 0;
    let j = 0;
    while j < XR_MN fuel XR_MN {
        xf_out[j] = 0;
        if j < n && xr_f(bm, j, XF_KIND) != XrKind.Hot && xf_cells(bm, j) == 0 {
            xf_out[j] = 2;
            xf_why[XrWhy.GUnk] = wadd(xf_why[XrWhy.GUnk], 1);
        }
        j = j + 1;
    }
    let seg = 0;
    let it = 0;
    while it <= XR_MN fuel 65 {
        it = it + 1;
        seg = xf_form(bm, bo);
        let nf = xr_fp_block(c, d, bo, seg, nk, r, mutant);
        if nf == 0 {
            break;
        }
        let p = 0;
        while p < seg && p < XR_MN fuel XR_MN {
            let f = xr_pget(p);
            let src = xf_src[p];
            if f != 0 && src < XR_MN {
                if xr_f(bo, p, XF_KIND) == XrKind.Hot {
                    xf_out[src] = 1;
                    let dc = xr_f(bo, p, XF_DEF);
                    if f != XrWhy.Static && dc < 2 && xr_append(bd, bo, p) == 1 {
                        let nb = xr_len(bd);
                        if nb > 0 {
                            xr_fset(bd, nb - 1, XF_DEF, dc + 1);
                        }
                        xf_bdef = wadd(xf_bdef, 1);
                    } else {
                        xf_bdrop = wadd(xf_bdrop, 1);
                    }
                } else {
                    xf_out[src] = 2;
                    if f < 32 {
                        xf_why[f] = wadd(xf_why[f], 1);
                    }
                }
            }
            p = p + 1;
        }
    }
    // the serial part's invalid transactions change nothing: dropped
    xr_seq_block(c, d, bo, r);
    let m = xr_len(bo);
    let k = 0;
    while k < m && k < XR_MN fuel XR_MN {
        xr_keep[k] = 1;
        if k >= seg && xr_res_v(r, k) == 0 {
            xr_keep[k] = 0;
            xf_bdrop = wadd(xf_bdrop, 1);
        }
        k = k + 1;
    }
    xr_compact(bo);
    xf_seg = seg;
    return seg;
}

