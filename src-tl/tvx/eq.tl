// eqx (prefix tve_): per-function functional equivalence of two tl0
// functions on top of tvx's source-side symbolic executor (src.tl). Both
// functions run on the same path (tvp_*) with shared unknowns: their
// parameters are tvx terms the target chooses, so the two runs meet in the
// same hash-consed terms. src.tl runs in its eqx mode (tvs_eqx): every
// call is inlined except to the word contracts (exec/word.tl w_mul, w_add,
// w_div), which stay opaque calls in the effect log; tve_replay then plays
// that log on a word memory of its own, with the contracts as exact u256
// operations, and resolves every load term to the store it reads.
//
// Memory model of the replay (a precondition of every eqx result): an
// address is base + constant; the bases that are a parameter, a pointer
// global's entry value (LOAD at epoch 0 of a constant address) or the
// absolute globals are pairwise disjoint regions; any other pair of
// different bases may alias (the load stays unresolved and cannot match).
//
// Target 1 (tve_spend): xe/xe_kern.tl xe_spend(g, p) against
// node/handler.tl hd_spend(d, gas, price) with price's low limb p and its
// high limbs 0:
//   (a) xe_spend(g, p) != XE_U64 implies the word at d is
//       (xe_spend(g, p), 0, 0, 0), whichever branch hd_spend takes;
//   (b) on hd_spend's u64 branches (p == 0 or its division guard)
//       xe_spend(g, p) != XE_U64;
//   (c) a quotient xe_spend returns is never XE_U64.
// Paths are refuted only by these lemmas:
//   L1 (division bound): p > 0 implies g <= floor(K/p) iff mulhi(g,p) == 0
//      and g*p <= K;
//   L2 (product limbs): the u256 product of two u64 limbs is
//      (wmul(g,p), mulhi(g,p), 0, 0), so mulhi(g,p) == 0 iff g*p < 2^64;
//   L3 (quotient bound): a / k <= floor((2^64-1)/k) < 2^64-1 for k >= 2;
// and by folding a path's own facts (a fact whose terms, with the path's
// pinned constants put in, evaluate to its negation; empty bounds).

const TVE_MW = 1024;
const TVE_MAXP = 4096;

var tve_wa: [u64; TVE_MW];
var tve_wz: [u64; TVE_MW];
var tve_wv: [u64; TVE_MW];
var tve_we: [u64; TVE_MW];
var tve_nw: u64;
var tve_mg: [u64; TVT_N];
var tve_mv: [u64; TVT_N];
var tve_gen: u64;
var tve_deep: u64;
var tve_bad: u64;       // the replay met a call it has no contract for
var tve_nh: u64;        // fresh unknowns made by the replay
var tve_xa: [u64; 4];
var tve_xb: [u64; 4];
var tve_xr: [u64; 4];
var tve_sb: u64;
var tve_so: u64;
// the contract functions' indexes + 1
var tve_fmul: u64;
var tve_fadd: u64;
var tve_fdiv: u64;
// counts over a target's paths
var tve_npaths: u64;
var tve_nfeas: u64;
var tve_nfold: u64;
var tve_nl1: u64;
var tve_nexit: u64;
var tve_npre: u64;
var tve_ul1: u64;
var tve_ul2: u64;
var tve_ul3: u64;
var tve_nassume: u64;
var tve_ncmp: u64;
var tve_why: u64;       // the failed obligation: 1 (a), 2 (b), 3 (c), 4 a side trapped, 5 a side skipped, 6 budget, 7 names
var tve_skipr: u64;
var tve_rv: u64;        // xe_spend's return on the last path
var tve_d0: u64;        // hd_spend's word limbs on it
var tve_d1: u64;
var tve_d2: u64;
var tve_d3: u64;
var tve_oka: u64;      // the sides' outcome kinds on the last path
var tve_okb: u64;
var tve_tline: u64;
var tve_verbose: u64;  // eqx -v: one line per path    // the source line hd_spend's run stopped at

// ---- names ----

// The function index + 1 whose name is the |-separated piece k of tve_nm.
// The names targets use, |-separated, by number (TVN_*).
const TVE_NML = 512;
var tve_nm: [u8; TVE_NML] = "hd_spend|xe_spend|w_mul|w_add|w_div|hd_ftt_sg|np_sstore|xe_sst_gas|sx_ent|w_eq|w_is_zero|cold|ev_use|cur|orig|val|g|rf|hd_ftt_rf|gp_tab|GP_WARM|GP_SSTORE_SET|GP_SSTORE_RESET|GP_SSTORE_CLEAR_REFUND|GP_SSTORE_SET_REFUND|let|if|";
const TVN_HD_SPEND = 0;
const TVN_XE_SPEND = 1;
const TVN_W_MUL = 2;
const TVN_W_ADD = 3;
const TVN_W_DIV = 4;
const TVN_HD_FTT_SG = 5;
const TVN_NP_SSTORE = 6;
const TVN_XE_SST_GAS = 7;
const TVN_SX_ENT = 8;
const TVN_W_EQ = 9;
const TVN_W_IS_ZERO = 10;
const TVN_COLD = 11;
const TVN_EV_USE = 12;
const TVN_CUR = 13;
const TVN_ORIG = 14;
const TVN_VAL = 15;
const TVN_G = 16;
const TVN_RF = 17;
const TVN_HD_FTT_RF = 18;
const TVN_GP_TAB = 19;
const TVN_GP_WARM = 20;
const TVN_GP_SET = 21;
const TVN_GP_RESET = 22;
const TVN_GP_CLEAR_REFUND = 23;
const TVN_GP_SET_REFUND = 24;
var tve_np0: u64;
var tve_nln: u64;

// Name k's offset into tve_np0 and length into tve_nln.
fn tve_piece(k: u64) -> u64 {
    let p0 = 0;
    let n = 0;
    let i = 0;
    while i < TVE_NML && n < k fuel TVE_NML {
        if tve_nm[i] == '|' {
            n = n + 1;
            p0 = i + 1;
        }
        i = i + 1;
    }
    let p1 = p0;
    while p1 < TVE_NML && tve_nm[p1] != '|' && tve_nm[p1] != 0 fuel TVE_NML {
        p1 = p1 + 1;
    }
    tve_np0 = p0;
    tve_nln = wsub(p1, p0);
    return 0;
}

// Symbol s is named name k (tve_piece(k) first).
fn tve_symis(s: u64) -> u64 {
    if s >= SYM_CAP || sym_len[s] != tve_nln {
        return 0;
    }
    let a = sym_start[s];
    let j = 0;
    while j < tve_nln && j < 64 fuel 64 {
        let q = wadd(a, j);
        let u = wadd(tve_np0, j);
        if q >= POOL_CAP || u >= TVE_NML || sym_pool[q] != tve_nm[u] {
            return 0;
        }
        j = j + 1;
    }
    return 1;
}

// The function index + 1 named name k.
fn tve_byname(k: u64) -> u64 {
    tve_piece(k);
    let f = 0;
    while f < n_fl && f < MAX_FN fuel MAX_FN {
        if tve_symis(fl_sym[f]) {
            return f + 1;
        }
        f = f + 1;
    }
    return 0;
}

// The symbol named name k, SYM_CAP if none.
fn tve_sym(k: u64) -> u64 {
    tve_piece(k);
    let s = 0;
    while s < SYM_CAP fuel SYM_CAP {
        if tve_symis(s) {
            return s;
        }
        s = s + 1;
    }
    return SYM_CAP;
}

// ---- running a function on given argument terms ----

// Run function i's source on the current path with its parameters bound
// to tvs_cav[0..n): one tvc_out(TVC_SRC, ..). The entry span checks of i
// are not modeled (its @span is a precondition of the result).
fn tve_run(i: u64, n: u64) -> u64 {
    tvs_fn = i;
    tvs_st = 0;
    tvs_rflag = 0;
    tvs_rv = 0;
    tvs_en = 0;
    tvs_eb = 0;
    tvs_cn = n;
    tvs_nassume = 0;
    tvs_isym = 0;
    if i >= MAX_FN {
        tvs_stop(TSR_SYNTAX);
        return 0;
    }
    let b = tvs_params(i, 1, 0);
    if tvs_st != 0 || b == 0 {
        tvs_stop(TSR_SYNTAX);
        return 0;
    }
    tvs_pre(TVS_DEP, i);
    if tvs_st != 0 {
        return 0;
    }
    tvs_tp = b;
    tvs_block(TVS_DEP);
    if tvs_st != 0 {
        return 0;
    }
    if tvs_rflag != 0 {
        tvc_out(TVC_SRC, TVO_RET, tvs_rv);
    } else {
        tvc_out(TVC_SRC, TVO_RET, tvt_k(0));
    }
    return 0;
}

// ---- addresses ----

// Split address t into base tve_sb and constant offset tve_so (the
// absolute base is TVT_N).
fn tve_split(t: u64) -> u64 {
    if tvt_isk(t) {
        tve_sb = TVT_N;
        tve_so = tvt_kval(t);
        return 0;
    }
    if tvt_kind(t) == TVK_LIN && tvt_ta(t) == 1 && tvt_isk(tvt_tc(t)) {
        tve_sb = tvt_tb(t);
        tve_so = tvt_kval(tvt_tc(t));
        return 0;
    }
    tve_sb = t;
    tve_so = 0;
    return 0;
}

// A region root: the absolute globals, a parameter, or a pointer global's
// entry value.
fn tve_root(b: u64) -> u64 {
    if b == TVT_N {
        return 1;
    }
    if tvt_kind(b) != TVK_VAR {
        return 0;
    }
    if tvt_ta(b) == TVV_PARAM {
        return 1;
    }
    if tvt_ta(b) == TVV_LOAD && (tvt_tb(b) >> 4) == 0 && tvt_isk(tvt_tc(b)) {
        return 1;
    }
    return 0;
}

// May [a1, a1+s1) and [a2, a2+s2) overlap?
fn tve_alias(a1: u64, s1: u64, a2: u64, s2: u64) -> u64 {
    tve_split(a1);
    let b1 = tve_sb;
    let o1 = tve_so;
    tve_split(a2);
    let b2 = tve_sb;
    let o2 = tve_so;
    if b1 == b2 {
        return wsub(o2, o1) < s1 || wsub(o1, o2) < s2;
    }
    if tve_root(b1) && tve_root(b2) {
        return 0;
    }
    return 1;
}

// The value a load of size bytes at addr reads at epoch e of the replay.
fn tve_resolve(e: u64, addr: u64, size: u64) -> u64 {
    let j = tve_nw;
    if j > TVE_MW {
        return tvt_loadvar(e, addr, size);
    }
    while j > 0 fuel TVE_MW {
        j = j - 1;
        if tve_we[j] < e {
            if tve_wa[j] == addr && tve_wz[j] == size {
                return tve_wv[j];
            }
            if tve_alias(tve_wa[j], tve_wz[j], addr, size) {
                return tvt_loadvar(e, addr, size);
            }
        }
    }
    return tvt_loadvar(0, addr, size);
}

fn tve_put(e: u64, addr: u64, size: u64, v: u64) -> u64 {
    let n = tve_nw;
    if n >= TVE_MW {
        tve_bad = 1;
        return 0;
    }
    tve_we[n] = e;
    tve_wa[n] = addr;
    tve_wz[n] = size;
    tve_wv[n] = v;
    tve_nw = n + 1;
    return 0;
}

// ---- substitution ----

// t with every load resolved by the replay and every value the path pins
// to one constant put in.
@rec(200) fn tve_sub(dep: u64, t: u64) -> u64 {
    if t <= 1 || t >= TVT_N {
        return t;
    }
    if tve_mg[t] == tve_gen {
        return tve_mv[t];
    }
    if dep == 0 {
        tve_deep = 1;
        return t;
    }
    let k = tvt_kind(t);
    if k == TVK_CONST {
        return t;
    }
    let a = tvt_ta(t);
    let b = tvt_tb(t);
    let c = tvt_tc(t);
    let r = t;
    if k == TVK_VAR {
        if a == TVV_LOAD {
            r = tve_resolve(b >> 4, tve_sub(dep - 1, c), b & 15);
        }
    } else if k == TVK_LIN {
        r = tvt_add(tvt_scale(tve_sub(dep - 1, b), a), tve_sub(dep - 1, c));
    } else if k == TVK_MUL {
        r = tvt_mul(tve_sub(dep - 1, a), tve_sub(dep - 1, b));
    } else if k == TVK_AND {
        r = tvt_and(tve_sub(dep - 1, a), tve_sub(dep - 1, b));
    } else if k == TVK_OR {
        r = tvt_or(tve_sub(dep - 1, a), tve_sub(dep - 1, b));
    } else if k == TVK_XOR {
        r = tvt_xor(tve_sub(dep - 1, a), tve_sub(dep - 1, b));
    } else if k == TVK_SHL {
        r = tvt_shl(tve_sub(dep - 1, a), tve_sub(dep - 1, b));
    } else if k == TVK_SHR {
        r = tvt_shr(tve_sub(dep - 1, a), tve_sub(dep - 1, b));
    } else if k == TVK_UDIV {
        r = tvt_udiv(tve_sub(dep - 1, a), tve_sub(dep - 1, b));
    } else if k == TVK_UREM {
        r = tvt_urem(tve_sub(dep - 1, a), tve_sub(dep - 1, b));
    } else if k == TVK_MULHI {
        r = tvt_mulhi(tve_sub(dep - 1, a), tve_sub(dep - 1, b));
    } else if k == TVK_BOOL {
        r = tvt_bool(tve_sub(dep - 1, a));
    } else if k == TVK_ULT {
        r = tvt_ult(tve_sub(dep - 1, a), tve_sub(dep - 1, b));
    } else if k == TVK_EQ {
        r = tvt_eq(tve_sub(dep - 1, a), tvt_k(0));
    } else if k == TVK_CADD {
        r = tvt_cadd(tve_sub(dep - 1, a), tve_sub(dep - 1, b));
    } else if k == TVK_CMUL {
        r = tvt_cmul(tve_sub(dep - 1, a), tve_sub(dep - 1, b));
    } else if k == TVK_NOTP {
        r = tvt_notp(tve_sub(dep - 1, a));
    }
    if r > 1 && tvt_ispred(r) == 0 && tvt_isk(r) == 0 {
        let lo = tvp_lo(r);
        if lo == tvp_hi(r) {
            r = tvt_k(lo);
        }
    }
    tve_mg[t] = tve_gen;
    tve_mv[t] = r;
    return r;
}

fn tve_s(t: u64) -> u64 {
    return tve_sub(200, t);
}

// ---- zero limbs ----

@rec(64) fn tve_inor(dep: u64, d: u64, u: u64) -> u64 {
    if d == u {
        return 1;
    }
    if dep == 0 || tvt_kind(d) != TVK_OR {
        return 0;
    }
    return tve_inor(dep - 1, tvt_ta(d), u) || tve_inor(dep - 1, tvt_tb(d), u);
}

// u is 0 on this path: a constant, a decided EQ, or an operand of an OR a
// decided EQ says is 0 (viszero's form).
fn tve_z(u: u64) -> u64 {
    if tvt_isk(u) {
        return tvt_kval(u) == 0;
    }
    if tvp_known(tvt_eq(u, tvt_k(0))) == 1 {
        return 1;
    }
    let i = 0;
    while i < tvp_nl && i < TVP_DV fuel TVP_DV {
        let b = tvp_lp[i];
        if tvp_lv[i] == 1 && tvt_kind(b) == TVK_EQ {
            let d = tvt_ta(b);
            if tvt_kind(d) == TVK_LIN && tvt_ta(d) == 1 && tvt_isk(tvt_tc(d)) && tvt_kval(tvt_tc(d)) == 0 {
                d = tvt_tb(d);
            }
            if tve_inor(64, d, u) {
                return 1;
            }
        }
        i = i + 1;
    }
    return 0;
}

// ---- the word contracts ----

fn tve_fresh() -> u64 {
    let n = tve_nh;
    tve_nh = wadd(n, 1);
    return tvt_havoc(2, n);
}

// The limbs of the words at a and b into tve_xa, tve_xb, as read before
// effect e.
fn tve_ld2(e: u64, a: u64, b: u64) -> u64 {
    let k = 0;
    while k < 4 fuel 4 {
        tve_xa[k] = tve_resolve(e, tvt_add(a, tvt_k(8 * k)), 8);
        tve_xb[k] = tve_resolve(e, tvt_add(b, tvt_k(8 * k)), 8);
        k = k + 1;
    }
    return 0;
}

fn tve_hz(w: u64) -> u64 {
    if w == 0 {
        return tve_z(tve_xa[1]) && tve_z(tve_xa[2]) && tve_z(tve_xa[3]);
    }
    return tve_z(tve_xb[1]) && tve_z(tve_xb[2]) && tve_z(tve_xb[3]);
}

fn tve_unknown4() -> u64 {
    let k = 0;
    while k < 4 fuel 4 {
        tve_xr[k] = tve_fresh();
        k = k + 1;
    }
    return 0;
}

// Effect e: d = a op b as u256 (op 1 w_mul, 2 w_add, 3 w_div).
fn tve_word(op: u64, e: u64, d: u64, a: u64, b: u64) -> u64 {
    tve_ld2(e, a, b);
    if op == 1 {
        if tve_hz(0) && tve_hz(1) {
            // L2: the 128-bit product's limbs
            tve_xr[0] = tvt_mul(tve_xa[0], tve_xb[0]);
            tve_xr[1] = tvt_mulhi(tve_xa[0], tve_xb[0]);
            tve_xr[2] = tvt_k(0);
            tve_xr[3] = tvt_k(0);
            tve_ul2 = wadd(tve_ul2, 1);
        } else {
            tve_unknown4();
        }
    } else if op == 2 {
        let cy = 0;
        let k = 0;
        while k < 4 fuel 4 {
            let x = tve_xa[k];
            let y = tve_xb[k];
            let v1 = tvp_decide(tvt_cadd(x, y));
            let s1 = tvt_add(x, y);
            let v2 = tvp_decide(tvt_cadd(s1, tvt_k(cy)));
            tve_xr[k] = tvt_add(s1, tvt_k(cy));
            cy = (v1 | v2) & 1;
            k = k + 1;
        }
    } else {
        let q = tve_xb[0];
        if tve_hz(1) && tvt_isk(q) && tvt_kval(q) == 0 {
            tve_xr[0] = tvt_k(0);
            tve_xr[1] = tvt_k(0);
            tve_xr[2] = tvt_k(0);
            tve_xr[3] = tvt_k(0);
        } else if tve_hz(1) && tvt_isk(q) && tve_hz(0) {
            tve_xr[0] = tvt_udiv(tve_xa[0], q);
            tve_xr[1] = tvt_k(0);
            tve_xr[2] = tvt_k(0);
            tve_xr[3] = tvt_k(0);
        } else {
            tve_unknown4();
        }
    }
    let j = 0;
    while j < 4 fuel 4 {
        tve_put(e, tvt_add(d, tvt_k(8 * j)), 8, tve_xr[j]);
        j = j + 1;
    }
    return 0;
}

// Play the source side's effect log on the replay memory.
fn tve_replay() -> u64 {
    tve_nw = 0;
    let n = tvc_ne[TVC_SRC];
    let i = 0;
    while i < n && i < TVC_NE fuel TVC_NE {
        let e = tvc_ei(TVC_SRC, i);
        let k = tvc_ek[e];
        if k == TVE_STORE {
            tve_put(i, tve_s(tvc_ea[e]), tvc_eb[e], tve_s(tvc_ec[e]));
        } else if k == TVE_CALL {
            let f = wadd(tvc_ea[e], 1);
            let s0 = wadd(TVC_NA, tvc_eb[e]);
            let op = 0;
            if f == tve_fmul {
                op = 1;
            } else if f == tve_fadd {
                op = 2;
            } else if f == tve_fdiv {
                op = 3;
            }
            if op == 0 || tvc_ec[e] != 3 || s0 >= 32766 {
                tve_bad = 1;
                return 0;
            }
            tve_word(op, i, tve_s(tvc_av[s0]), tve_s(tvc_av[s0 + 1]), tve_s(tvc_av[s0 + 2]));
        } else {
            tve_bad = 1;
            return 0;
        }
        i = i + 1;
    }
    return 0;
}

// ---- path refutation ----

// The path's facts contradict themselves once its pinned constants are put
// in, or a term's bounds are empty.
fn tve_folded() -> u64 {
    let i = 0;
    while i < tvp_nl && i < TVP_DV fuel TVP_DV {
        let b = tvp_lp[i];
        let v = tvp_lv[i];
        let s = tve_s(b);
        if s <= 1 && s != v {
            return 1;
        }
        // x + k < c with x's bounds: [lo(x) + k, hi(x) + k] when it does not wrap
        if tvt_kind(s) == TVK_ULT && tvt_isk(tvt_tb(s)) && tvt_kind(tvt_ta(s)) == TVK_LIN {
            let l = tvt_ta(s);
            if tvt_ta(l) == 1 && tvt_isk(tvt_tc(l)) {
                let x = tvt_tb(l);
                let k = tvt_kval(tvt_tc(l));
                let c = tvt_kval(tvt_tb(s));
                let lo = tvp_lo(x);
                let hi = tvp_hi(x);
                if hi <= TVT_MAXK - k {
                    if v == 0 && wadd(hi, k) < c {
                        return 1;
                    }
                    if v == 1 && wadd(lo, k) >= c {
                        return 1;
                    }
                }
            }
        }
        i = i + 1;
    }
    let j = 0;
    while j < TVP_FH fuel TVP_FH {
        if tvp_bg[j] == tvp_gen && tvp_blo[j] > tvp_bhi[j] {
            return 1;
        }
        j = j + 1;
    }
    return 0;
}

// L1 refutes the path: a fact ULT(UDIV(K, p), g) (g > K/p) with p != 0
// decided, against what the path says of mulhi(g, p) and g*p.
fn tve_l1() -> u64 {
    let i = 0;
    while i < tvp_nl && i < TVP_DV fuel TVP_DV {
        let b = tvp_lp[i];
        let v = tvp_lv[i];
        if tvt_kind(b) == TVK_ULT && tvt_kind(tvt_ta(b)) == TVK_UDIV && tvt_isk(tvt_ta(tvt_ta(b))) {
            let kk = tvt_kval(tvt_ta(tvt_ta(b)));
            let p = tvt_tb(tvt_ta(b));
            let g = tvt_tb(b);
            if tvp_known(tvt_eq(p, tvt_k(0))) == 0 {
                let hz = tvp_known(tvt_eq(tvt_mulhi(g, p), tvt_k(0)));
                let x = tvt_mul(g, p);
                if v == 0 && (hz == 0 || tvp_lo(x) > kk) {
                    return 1;
                }
                if v == 1 && hz == 1 && tvp_hi(x) <= kk {
                    return 1;
                }
            }
        }
        i = i + 1;
    }
    return 0;
}

// ---- target 1 ----

// r != 2^64-1 on this path: constant, L3 (a quotient by k >= 2), or bounds.
fn tve_notmax(r: u64) -> u64 {
    if tvt_isk(r) {
        return tvt_kval(r) != TVT_MAXK;
    }
    if tvt_kind(r) == TVK_UDIV && tvt_isk(tvt_tb(r)) && tvt_kval(tvt_tb(r)) >= 2 {
        tve_ul3 = wadd(tve_ul3, 1);
        return 1;
    }
    if tvp_known(tvt_eq(r, tvt_k(TVT_MAXK))) == 0 || tvp_hi(r) < TVT_MAXK {
        return 1;
    }
    return 0;
}

// ---- targets ----
//
// A target is a small table (tve_def): function A, function B or a slice
// of B (its statements after 'let <from> = ...;' up to the first
// 'if <to>(...'), shared terms S[0..ns) built on each path, A's and B's
// arguments (or B's slice locals) as S indexes, exclusion clauses (the
// precondition's complement) and the statements compared. Both functions
// run on the same path, B first, with the same unknowns.

const TVE_NS = 16;
const SK_PARAM = 1;   // a fresh unknown: parameter a, bounded by b when b != 0
const SK_LOAD = 2;    // the u64 at S[a] on entry (a word's low limb)
const SK_K = 3;       // the constant a
const SK_CALL = 4;    // f(S[b]) + c, f the function named a (its return)
const SK_WEQ = 5;     // BOOL(word at S[a] == word at S[b])
const SK_WZ = 6;      // BOOL(word at S[a] == 0)
const SK_PIN = 7;     // the global array named a, entry const named b, pinned to c
const R_ARET = 1;     // A's return
const R_BRET = 2;     // B's return
const R_AGLOB = 3;    // the u64 global named x after A
const R_BLOC = 4;     // B's slice local named x at the slice's end
const R_S = 5;        // S[x]
var tve_tna: u64;
var tve_tnb: u64;
var tve_bsl: u64;     // B is a slice
var tve_slf: u64;
var tve_slt: u64;
var tve_ns: u64;
var tve_sk: [u64; TVE_NS];
var tve_s1: [u64; TVE_NS];
var tve_s2: [u64; TVE_NS];
var tve_s3: [u64; TVE_NS];
var tve_sv: [u64; TVE_NS];    // the shared terms on this path
var tve_naa: u64;
var tve_aa: [u64; 8];
var tve_nba: u64;
var tve_ba: [u64; 8];
var tve_bl: [u64; 8];         // a slice local's name, bound to S[tve_ba]
var tve_nx: u64;              // exclusion clauses: literals S[x] != 0 is v, all of which hold
var tve_xn: [u64; 8];
var tve_xs: [u64; 32];
var tve_xv: [u64; 32];
var tve_nst: u64;
var tve_lk: [u64; 4];
var tve_lx: [u64; 4];
var tve_rk: [u64; 4];
var tve_rx: [u64; 4];
var tve_sm: [u64; 4];         // the clauses (bit k: clause k) that exclude the statement
var tve_snm: [u64; 4];        // its name, for the output
var tve_blv: [u64; 8];        // B's slice locals at its end, by statement side (2 * st + side)
var tve_spk: u64;             // target 1: hd_spend's own obligations
var tve_wst: u64;             // the statement that failed
var tve_lhs: u64;
var tve_rhs: u64;
var tve_npart: u64;           // paths outside the word partition (contradictory equalities)
var tve_nexcl: u64;           // statements not compared: an exclusion clause held

fn tve_tclear() -> u64 {
    tve_ns = 0;
    tve_naa = 0;
    tve_nba = 0;
    tve_nx = 0;
    tve_nst = 0;
    tve_bsl = 0;
    tve_spk = 0;
    return 0;
}
fn tve_add(k: u64, a: u64, b: u64, c: u64) -> u64 {
    let i = tve_ns;
    if i >= TVE_NS {
        tve_bad = 1;
        return 0;
    }
    tve_sk[i] = k;
    tve_s1[i] = a;
    tve_s2[i] = b;
    tve_s3[i] = c;
    tve_ns = i + 1;
    return i;
}
fn tve_arga(x: u64) -> u64 {
    if tve_naa < 8 {
        tve_aa[tve_naa] = x;
        tve_naa = tve_naa + 1;
    }
    return 0;
}
fn tve_argb(nm: u64, x: u64) -> u64 {
    if tve_nba < 8 {
        tve_bl[tve_nba] = nm;
        tve_ba[tve_nba] = x;
        tve_nba = tve_nba + 1;
    }
    return 0;
}
// Start exclusion clause k (k == tve_nx) and add literal (S[x] != 0) == v.
fn tve_lit(k: u64, x: u64, v: u64) -> u64 {
    if k >= 8 || k > tve_nx {
        return 0;
    }
    if k == tve_nx {
        tve_xn[k] = 0;
        tve_nx = k + 1;
    }
    let j = tve_xn[k];
    if j < 4 {
        tve_xs[k * 4 + j] = x;
        tve_xv[k * 4 + j] = v;
        tve_xn[k] = j + 1;
    }
    return 0;
}
fn tve_stm(nm: u64, lk: u64, lx: u64, rk: u64, rx: u64, mask: u64) -> u64 {
    let i = tve_nst;
    if i < 4 {
        tve_snm[i] = nm;
        tve_lk[i] = lk;
        tve_lx[i] = lx;
        tve_rk[i] = rk;
        tve_rx[i] = rx;
        tve_sm[i] = mask;
        tve_nst = i + 1;
    }
    return 0;
}

// The SSTORE twins' shared words: S0 the entry e, S1 val's address, S2
// cur = sx_ent(e) + 40, S3 orig = sx_ent(e) + 72 (state.tl's entry layout).
fn tve_sst_words() -> u64 {
    tve_add(SK_PARAM, 0, 0, 0);
    tve_add(SK_PARAM, 1, 0, 0);
    tve_add(SK_CALL, TVN_SX_ENT, 0, 40);
    tve_add(SK_CALL, TVN_SX_ENT, 0, 72);
    tve_arga(0);
    tve_arga(1);
    return 0;
}

// The targets (1..TVE_NT).
const TVE_NT = 3;
fn tve_def(t: u64) -> u64 {
    tve_tclear();
    if t == 1 {
        // hd_spend(d, g, price) == xe_spend(g, p), p price's low limb
        tve_tna = TVN_HD_SPEND;
        tve_tnb = TVN_XE_SPEND;
        tve_add(SK_PARAM, 0, TVT_MAXK - 32, 0);  // S0 d (@span: no wrap)
        tve_add(SK_PARAM, 1, 0, 0);              // S1 g
        tve_add(SK_PARAM, 2, TVT_MAXK - 32, 0);  // S2 price
        tve_add(SK_LOAD, 2, 0, 0);               // S3 p
        tve_arga(0);
        tve_arga(1);
        tve_arga(2);
        tve_argb(0, 1);
        tve_argb(0, 3);
        tve_spk = 1;
        return 1;
    }
    if t == 2 {
        // hd_ftt_sg(e, val) == np_sstore's dynamic part at cold == 0, for
        // every gp_tab (its loads are shared unknowns): (g, rf)
        tve_tna = TVN_HD_FTT_SG;
        tve_tnb = TVN_NP_SSTORE;
        tve_sst_words();
        let z = tve_add(SK_K, 0, 0, 0);          // S4 0
        tve_bsl = 1;
        tve_slf = TVN_COLD;
        tve_slt = TVN_EV_USE;
        tve_argb(TVN_CUR, 2);
        tve_argb(TVN_ORIG, 3);
        tve_argb(TVN_VAL, 1);
        tve_argb(TVN_G, z);
        tve_argb(TVN_COLD, z);
        tve_stm(TVN_G, R_ARET, 0, R_BLOC, TVN_G, 0);
        tve_stm(TVN_RF, R_AGLOB, TVN_HD_FTT_RF, R_BLOC, TVN_RF, 0);
        return 1;
    }
    if t == 3 {
        // xe_sst_gas(cur == val, orig == cur) == hd_ftt_sg's g at the T7+
        // table, but on a clean zero slot (0 -> x, XeStat.Slow); rf == 0
        // on the kernel's cases (no zero transition, no restore)
        tve_tna = TVN_HD_FTT_SG;
        tve_tnb = TVN_XE_SST_GAS;
        tve_sst_words();
        let cv = tve_add(SK_WEQ, 2, 1, 0);       // S4 cur == val
        let oc = tve_add(SK_WEQ, 3, 2, 0);       // S5 orig == cur
        let zo = tve_add(SK_WZ, 3, 0, 0);        // S6 orig == 0
        let zc = tve_add(SK_WZ, 2, 0, 0);        // S7 cur == 0
        let zv = tve_add(SK_WZ, 1, 0, 0);        // S8 val == 0
        let ov = tve_add(SK_WEQ, 3, 1, 0);       // S9 orig == val
        tve_add(SK_PIN, TVN_GP_TAB, TVN_GP_WARM, 100);           // exec/gas.tl, T7+
        tve_add(SK_PIN, TVN_GP_TAB, TVN_GP_SET, 5100);
        tve_add(SK_PIN, TVN_GP_TAB, TVN_GP_RESET, 2900);
        tve_add(SK_PIN, TVN_GP_TAB, TVN_GP_CLEAR_REFUND, 0);
        tve_add(SK_PIN, TVN_GP_TAB, TVN_GP_SET_REFUND, 5000);
        let z = tve_add(SK_K, 0, 0, 0);          // S15 0
        tve_argb(0, cv);
        tve_argb(0, oc);
        tve_lit(0, cv, 0);                       // X0 clean zero: cur != val, orig == cur == 0
        tve_lit(0, oc, 1);
        tve_lit(0, zo, 1);
        tve_lit(1, zc, 1);                       // X1, X2 a zero transition (TIP-1060 credit, Slow)
        tve_lit(1, zv, 0);
        tve_lit(2, zc, 0);
        tve_lit(2, zv, 1);
        tve_lit(3, ov, 1);                       // X3 restore: orig == val != cur
        tve_lit(3, oc, 0);
        tve_stm(TVN_G, R_ARET, 0, R_BRET, 0, 1);
        tve_stm(TVN_RF, R_AGLOB, TVN_HD_FTT_RF, R_S, z, 14);
        return 1;
    }
    return 0;
}

// The slice of function f: tve_slf's 'let' statement's end to the first
// 'if tve_slt' statement, with B's locals bound; captures the statements'
// B locals into tve_blv.
fn tve_runslice(f: u64) -> u64 {
    tvs_fn = f;
    tvs_st = 0;
    tvs_rflag = 0;
    tvs_rv = 0;
    tvs_en = 0;
    tvs_eb = 0;
    tvs_nassume = 0;
    tvs_isym = 0;
    let k = 0;
    while k < 16 fuel 16 {
        tvs_cav[k] = tvt_havoc(4, k);
        k = k + 1;
    }
    tvs_cn = 16;
    let b = tvs_params(f, 1, 0);
    tvs_cn = 0;
    if tvs_st != 0 || b == 0 || b >= MAX_TOK {
        tvs_stop(TSR_SYNTAX);
        return 0;
    }
    let e = sf_match(b);
    let sf = tve_sym(tve_slf);
    let st = tve_sym(tve_slt);
    let ts = 0;
    let t = b + 1;
    while t < e && t < MAX_TOK - 2 && ts == 0 fuel MAX_TOK {
        if tvs_iskw(t, S_LET) && tvs_kind(t + 1) == TK_IDENT && tvs_val(t + 1) == sf {
            let u = t;
            while u < e && u < MAX_TOK && tvs_isp(u, P_SEMI) == 0 fuel MAX_TOK {
                u = u + 1;
            }
            ts = u + 1;
        }
        t = t + 1;
    }
    let te = 0;
    t = ts;
    while ts != 0 && t < e && t < MAX_TOK - 2 && te == 0 fuel MAX_TOK {
        if tvs_iskw(t, S_IF) && tvs_kind(t + 1) == TK_IDENT && tvs_val(t + 1) == st {
            te = t;
        }
        t = t + 1;
    }
    if ts == 0 || te == 0 {
        tvs_stop(TSR_SYNTAX);
        return 0;
    }
    k = 0;
    while k < tve_nba && k < 8 fuel 8 {
        tvs_bind(tve_sym(tve_bl[k]), tve_sv[tve_ba[k]]);
        k = k + 1;
    }
    tvs_tp = ts;
    let q = 0;
    while tvs_tp < te && tvs_st == 0 && tvs_rflag == 0 && q < 4096 fuel 4096 {
        tvs_stmt(TVS_DEP);
        q = q + 1;
    }
    if tvs_st != 0 {
        return 0;
    }
    if tvs_rflag != 0 || tvs_tp != te {
        tvs_stop(TSR_SYNTAX);
        return 0;
    }
    k = 0;
    while k < tve_nst && k < 4 fuel 4 {
        tve_blv[2 * k] = 0;
        tve_blv[2 * k + 1] = 0;
        if tve_lk[k] == R_BLOC {
            let sl = tvs_local(tve_sym(tve_lx[k]));
            if sl > 0 && sl <= TVS_ENV {
                tve_blv[2 * k] = tvs_ev[sl - 1];
            }
        }
        if tve_rk[k] == R_BLOC {
            let sl = tvs_local(tve_sym(tve_rx[k]));
            if sl > 0 && sl <= TVS_ENV {
                tve_blv[2 * k + 1] = tvs_ev[sl - 1];
            }
        }
        k = k + 1;
    }
    tvc_out(TVC_SRC, TVO_RET, tvt_k(0));
    return 0;
}

// ---- the word partition ----

var tve_un: [u64; 16];
var tve_up: [u64; 16];
var tve_nu: u64;

// W(x)'s node (0 is the zero word), 16 if full or t is no word unknown.
fn tve_unode(t: u64) -> u64 {
    if tvt_kind(t) != TVK_VAR || tvt_ta(t) != TVV_HAVOC || tvt_tb(t) != 3 {
        return 16;
    }
    let i = 1;
    while i < tve_nu && i < 16 fuel 16 {
        if tve_un[i] == t {
            return i;
        }
        i = i + 1;
    }
    if tve_nu >= 16 {
        return 16;
    }
    let n = tve_nu;
    tve_un[n] = t;
    tve_up[n] = n;
    tve_nu = n + 1;
    return n;
}
fn tve_ufind(x: u64) -> u64 {
    let r = x;
    let q = 0;
    while r < 16 && tve_up[r] != r && q < 16 fuel 16 {
        r = tve_up[r];
        q = q + 1;
    }
    return r;
}
var tve_ux: u64;
var tve_uy: u64;
// The word fact predicate b: W(x) == W(y) or W(x) == 0 (y 0); 0 if not one.
fn tve_ufact(b: u64) -> u64 {
    if tvt_kind(b) != TVK_EQ {
        return 0;
    }
    let d = tvt_ta(b);
    let x = tve_unode(d);
    if x < 16 {
        tve_ux = x;
        tve_uy = 0;
        return 1;
    }
    if tvt_kind(d) != TVK_LIN || tvt_ta(d) != 1 {
        return 0;
    }
    let r = tvt_tc(d);
    if tvt_kind(r) != TVK_LIN || tvt_ta(r) != TVT_MAXK || tvt_isk(tvt_tc(r)) == 0 || tvt_kval(tvt_tc(r)) != 0 {
        return 0;
    }
    x = tve_unode(tvt_tb(d));
    let y = tve_unode(tvt_tb(r));
    if x >= 16 || y >= 16 {
        return 0;
    }
    tve_ux = x;
    tve_uy = y;
    return 1;
}
// The path's word facts are a consistent equality partition (with the
// zero class): union the equalities, then check every disequality.
fn tve_wfeas() -> u64 {
    tve_nu = 1;
    tve_up[0] = 0;
    let pass = 0;
    while pass < 2 fuel 2 {
        let i = 0;
        while i < tvp_nl && i < TVP_DV fuel TVP_DV {
            if tve_ufact(tvp_lp[i]) {
                let a = tve_ufind(tve_ux);
                let c = tve_ufind(tve_uy);
                if pass == 0 && tvp_lv[i] == 1 && a < 16 && c < 16 {
                    tve_up[a] = c;
                }
                if pass == 1 && tvp_lv[i] == 0 && a == c {
                    return 0;
                }
            }
            i = i + 1;
        }
        pass = pass + 1;
    }
    return 1;
}

// ---- one path ----

fn tve_build() -> u64 {
    let i = 0;
    while i < tve_ns && i < TVE_NS fuel TVE_NS {
        let k = tve_sk[i];
        let a = tve_s1[i];
        let b = tve_s2[i];
        let c = tve_s3[i];
        let v = tvt_k(0);
        if k == SK_PARAM {
            v = tvt_param(a);
            if b != 0 {
                tvp_bound(v, 0, b);
            }
        } else if k == SK_LOAD && a < i {
            v = tvt_loadvar(0, tve_sv[a], 8);
        } else if k == SK_K {
            v = tvt_k(a);
        } else if k == SK_CALL && b < i {
            let f = tve_byname(a);
            tvc_side_reset(TVC_SRC);
            tvs_cav[0] = tve_sv[b];
            tve_run(wsub(f, 1), 1);
            tve_nassume = wadd(tve_nassume, tvs_nassume);
            if f == 0 || tvc_ok[TVC_SRC] != TVO_RET {
                return 1;
            }
            v = tvt_add(tvc_ov[TVC_SRC], tvt_k(c));
        } else if k == SK_WEQ && a < i && b < i {
            v = tvt_bool(tvt_eq(tvt_havoc(3, tve_sv[a]), tvt_havoc(3, tve_sv[b])));
        } else if k == SK_WZ && a < i {
            v = tvt_bool(tvt_eq(tvt_havoc(3, tve_sv[a]), tvt_k(0)));
        } else if k == SK_PIN {
            let ga = tve_sym(a);
            let gi = tve_sym(b);
            if ga >= SYM_CAP || gi >= SYM_CAP || gv_def[ga] == 0 || cn_def[gi] == 0 {
                return 1;
            }
            let ld = tvt_loadvar(0, tvt_k(wadd(gv_addr[ga], wmul(cn_val[gi], 8))), 8);
            tvp_bound(ld, c, c);
            v = tvt_k(c);
        } else {
            return 1;
        }
        tve_sv[i] = v;
        i = i + 1;
    }
    return 0;
}

fn tve_res(st: u64, side: u64, k: u64, x: u64, ra: u64, rb: u64, ne: u64) -> u64 {
    if k == R_ARET {
        return tve_s(ra);
    }
    if k == R_BRET {
        return tve_s(rb);
    }
    if k == R_AGLOB {
        let g = tve_sym(x);
        if g >= SYM_CAP {
            return 0;
        }
        return tve_s(tve_resolve(ne, tvt_k(gv_addr[g]), 8));
    }
    if k == R_BLOC {
        return tve_s(tve_blv[2 * st + side]);
    }
    if k == R_S && x < TVE_NS {
        return tve_s(tve_sv[x]);
    }
    return 0;
}

// One path of the target: 0 ok (or excluded), else the failed obligation
// (tve_why's codes; 1 with tve_wst the statement for a table statement).
fn tve_path(fa: u64, fb: u64) -> u64 {
    tve_gen = wadd(tve_gen, 1);
    tve_nh = 0;
    tve_bad = 0;
    tve_deep = 0;
    if tve_build() {
        tve_skipr = 0;
        return 5;
    }
    // the exclusion clauses' literals, decided up front
    let c = 0;
    while c < tve_nx && c < 8 fuel 8 {
        let j = 0;
        while j < tve_xn[c] && j < 4 fuel 4 {
            tvp_decide(tvt_ne(tve_sv[tve_xs[c * 4 + j]], tvt_k(0)));
            j = j + 1;
        }
        c = c + 1;
    }
    // B
    tvc_side_reset(TVC_SRC);
    if tve_bsl {
        tve_runslice(fb);
    } else {
        let k = 0;
        while k < tve_nba && k < 8 fuel 8 {
            tvs_cav[k] = tve_sv[tve_ba[k]];
            k = k + 1;
        }
        tve_run(fb, tve_nba);
    }
    let okb = tvc_ok[TVC_SRC];
    let rb = tvc_ov[TVC_SRC];
    tve_nassume = wadd(tve_nassume, tvs_nassume);
    // A
    tvc_side_reset(TVC_SRC);
    let k = 0;
    while k < tve_naa && k < 8 fuel 8 {
        tvs_cav[k] = tve_sv[tve_aa[k]];
        k = k + 1;
    }
    tve_run(fa, tve_naa);
    let oka = tvc_ok[TVC_SRC];
    let ra = tvc_ov[TVC_SRC];
    tve_oka = oka;
    tve_okb = okb;
    if tvs_tp < MAX_TOK {
        tve_tline = tok_line[tvs_tp];
    }
    tve_nassume = wadd(tve_nassume, tvs_nassume);
    if tve_spk {
        return tve_spend_tail(oka, okb, rb, tve_sv[0], tve_sv[2]);
    }
    if oka == TVO_SKIP || okb == TVO_SKIP {
        tve_skipr = tvc_ov[TVC_SRC];
        if okb == TVO_SKIP {
            tve_skipr = rb;
        }
        return 5;
    }
    tve_replay();
    if tve_bad || tve_deep {
        tve_skipr = 0;
        return 5;
    }
    if oka == TVO_TRAP || okb == TVO_TRAP {
        if tve_folded() {
            tve_nfold = wadd(tve_nfold, 1);
            return 0;
        }
        return 4;
    }
    if oka == TVO_EXIT || oka == TVO_DEAD || okb == TVO_EXIT || okb == TVO_DEAD {
        tve_nexit = wadd(tve_nexit, 1);
        return 0;
    }
    if oka != TVO_RET || okb != TVO_RET {
        return 4;
    }
    if tve_wfeas() == 0 {
        tve_npart = wadd(tve_npart, 1);
        return 0;
    }
    if tve_folded() {
        tve_nfold = wadd(tve_nfold, 1);
        return 0;
    }
    tve_nfeas = wadd(tve_nfeas, 1);
    let ne = tvc_ne[TVC_SRC];
    let s = 0;
    while s < tve_nst && s < 4 fuel 4 {
        // excluded by a clause in its mask that holds on this path
        let ex = 0;
        c = 0;
        while c < tve_nx && c < 8 fuel 8 {
            if ((tve_sm[s] >> c) & 1) != 0 {
                let all = 1;
                let j = 0;
                while j < tve_xn[c] && j < 4 fuel 4 {
                    if tvp_known(tvt_ne(tve_sv[tve_xs[c * 4 + j]], tvt_k(0))) != tve_xv[c * 4 + j] {
                        all = 0;
                    }
                    j = j + 1;
                }
                if all {
                    ex = 1;
                }
            }
            c = c + 1;
        }
        if ex {
            tve_nexcl = wadd(tve_nexcl, 1);
        } else {
            let l = tve_res(s, 0, tve_lk[s], tve_lx[s], ra, rb, ne);
            let r = tve_res(s, 1, tve_rk[s], tve_rx[s], ra, rb, ne);
            tve_ncmp = wadd(tve_ncmp, 1);
            if l == 0 || l != r {
                tve_wst = s;
                tve_lhs = l;
                tve_rhs = r;
                return 1;
            }
        }
        s = s + 1;
    }
    return 0;
}

// Target 1's obligations on one path, after both runs (hd_spend == xe_spend).
fn tve_spend_tail(oka: u64, okb: u64, rb: u64, dd: u64, pr: u64) -> u64 {
    if oka == TVO_SKIP || okb == TVO_SKIP {
        tve_skipr = tvc_ov[TVC_SRC];
        if okb == TVO_SKIP {
            tve_skipr = rb;
        }
        return 5;
    }
    tve_replay();
    if tve_bad || tve_deep {
        tve_skipr = 0;
        return 5;
    }
    if oka == TVO_TRAP || okb == TVO_TRAP {
        // a trap path the path's own facts rule out
        if tve_folded() {
            tve_nfold = wadd(tve_nfold, 1);
            return 0;
        }
        return 4;
    }
    if oka == TVO_EXIT {
        // hd_tw's scratch words are unset: hd_spend writes nothing
        tve_nexit = wadd(tve_nexit, 1);
        return 0;
    }
    if oka != TVO_RET || okb != TVO_RET {
        return 4;
    }
    let ncall = 0;
    let ne = tvc_ne[TVC_SRC];
    let i = 0;
    while i < ne && i < TVC_NE fuel TVC_NE {
        if tvc_ek[tvc_ei(TVC_SRC, i)] == TVE_CALL {
            ncall = wadd(ncall, 1);
        }
        i = i + 1;
    }
    // the precondition: price's high limbs are 0
    let fits = tve_z(tvt_loadvar(0, tvt_add(pr, tvt_k(8)), 8)) && tve_z(tvt_loadvar(0, tvt_add(pr, tvt_k(16)), 8)) && tve_z(tvt_loadvar(0, tvt_add(pr, tvt_k(24)), 8));
    if tve_verbose {
        put('#');
        put(' ');
        tvp_put_path();
        put(' ');
        put_num(oka);
        put(' ');
        put_num(okb);
        put(' ');
        put_num(ncall);
        put(' ');
        put_num(fits);
        put(' ');
        put_num(tvp_nl);
        put(' ');
        tvt_put(4, tve_s(rb));
        put(10);
    }
    if fits == 0 {
        tve_npre = wadd(tve_npre, 1);
        return 0;
    }
    if tve_folded() {
        tve_nfold = wadd(tve_nfold, 1);
        return 0;
    }
    let r = tve_s(rb);
    tve_rv = r;
    tve_d0 = tve_s(tve_resolve(ne, dd, 8));
    tve_d1 = tve_s(tve_resolve(ne, tvt_add(dd, tvt_k(8)), 8));
    tve_d2 = tve_s(tve_resolve(ne, tvt_add(dd, tvt_k(16)), 8));
    tve_d3 = tve_s(tve_resolve(ne, tvt_add(dd, tvt_k(24)), 8));
    // (a), on every path the folding leaves (L1 not used)
    let rmax = tvt_isk(r) && tvt_kval(r) == TVT_MAXK;
    if rmax == 0 && tvp_known(tvt_eq(r, tvt_k(TVT_MAXK))) != 1 {
        tve_ncmp = wadd(tve_ncmp, 1);
        if tve_d0 != r || tve_z(tve_d1) == 0 || tve_z(tve_d2) == 0 || tve_z(tve_d3) == 0 {
            return 1;
        }
    }
    if tve_l1() {
        tve_nl1 = wadd(tve_nl1, 1);
        tve_ul1 = wadd(tve_ul1, 1);
        return 0;
    }
    tve_nfeas = wadd(tve_nfeas, 1);
    // (b): hd_spend's u64 branches (no word contract called)
    if ncall == 0 && (rmax || tve_notmax(r) == 0) {
        return 2;
    }
    // (c)
    if rmax == 0 && tve_notmax(r) == 0 {
        return 3;
    }
    return 0;
}


// Name k, printed.
fn tve_putname(k: u64) -> u64 {
    tve_piece(k);
    let j = 0;
    while j < tve_nln && j < 64 fuel 64 {
        let u = wadd(tve_np0, j);
        if u < TVE_NML {
            put(tve_nm[u]);
        }
        j = j + 1;
    }
    return 0;
}

fn tve_mark(k: u64, v: u64, w: u64) -> u64 {
    let f = tve_byname(k);
    if f > 0 && f <= MAX_FN {
        let s = fl_sym[f - 1];
        if s < SYM_CAP {
            tvs_eqo[s] = v;
            tvs_eqw[s] = w;
        }
    }
    return f;
}

// Target t over every path: 0 proven, 1 a failed obligation (tve_why), 2
// not run (tve_why 5, 6 or 7).
fn tve_target(t: u64) -> u64 {
    tve_npaths = 0;
    tve_nfeas = 0;
    tve_nfold = 0;
    tve_nl1 = 0;
    tve_nexit = 0;
    tve_npre = 0;
    tve_ul1 = 0;
    tve_ul2 = 0;
    tve_ul3 = 0;
    tve_nassume = 0;
    tve_ncmp = 0;
    tve_npart = 0;
    tve_nexcl = 0;
    tve_why = 0;
    tve_wst = 0;
    if tve_def(t) == 0 {
        tve_why = 7;
        return 2;
    }
    let fa = tve_byname(tve_tna);
    let fb = tve_byname(tve_tnb);
    // the word contracts: w_mul, w_add, w_div opaque (replayed as u256
    // operations); w_eq, w_is_zero as word predicates outside target 1
    let wp = 1;
    let wz = 2;
    if tve_spk {
        wp = 0;
        wz = 0;
    }
    tve_fmul = tve_mark(TVN_W_MUL, 1, 0);
    tve_fadd = tve_mark(TVN_W_ADD, 1, 0);
    tve_fdiv = tve_mark(TVN_W_DIV, 1, 0);
    let fe = tve_mark(TVN_W_EQ, wp, wp);
    let fz = tve_mark(TVN_W_IS_ZERO, wz, wz);
    if fa == 0 || fb == 0 || tve_fmul == 0 || tve_fadd == 0 || tve_fdiv == 0 || (tve_spk == 0 && (fe == 0 || fz == 0)) {
        tve_why = 7;
        return 2;
    }
    tvs_eqx = 1;
    tvt_reset();
    tvp_fn_begin();
    tvc_full = 0;
    let q = 0;
    while q < TVE_MAXP fuel TVE_MAXP {
        tvp_path_begin();
        let v = tve_path(wsub(fa, 1), wsub(fb, 1));
        if tvt_ovf || tvp_ovf || tvc_full || tvp_nondet {
            tve_why = 6;
            return 2;
        }
        tve_npaths = wadd(tve_npaths, 1);
        if v != 0 {
            tve_why = v;
            if v >= 4 {
                return 2;
            }
            return 1;
        }
        if tvp_next() == 0 {
            return 0;
        }
        q = q + 1;
    }
    tve_why = 6;
    return 2;
}


// ---- lemma spot checks ----

// L1, L2 and L3 on boundary values (the lemmas are proven by hand: q =
// floor(K/p) gives q*p <= K < (q+1)*p, and multiplication is monotone);
// the number of cases checked, or 0 when one fails.
@total fn tve_spv(i: u64) -> u64 {
    if i == 0 {
        return 1;
    }
    if i == 1 {
        return 2;
    }
    if i == 2 {
        return 3;
    }
    if i == 3 {
        return 7;
    }
    if i == 4 {
        return 999999999999;
    }
    if i == 5 {
        return 1000000000000;
    }
    if i == 6 {
        return 1000000000001;
    }
    if i == 7 {
        return 4294967295;
    }
    if i == 8 {
        return 4294967296;
    }
    if i == 9 {
        return 4294967297;
    }
    if i == 10 {
        return 9223372036854775808;
    }
    if i == 11 {
        return 18446744073709551615;
    }
    if i == 12 {
        return 18446744072709551616;
    }
    if i == 13 {
        return 18446744072709551615;
    }
    if i == 14 {
        return 9223372036354775808;
    }
    if i == 15 {
        return 6148914690903183872;
    }
    if i == 16 {
        return 1000000;
    }
    if i == 17 {
        return 1000000000;
    }
    if i == 18 {
        return 123456789012345;
    }
    if i == 19 {
        return 18446744073;
    }
    if i == 20 {
        return 18446744074;
    }
    if i == 21 {
        return 2147483648;
    }
    if i == 22 {
        return 65537;
    }
    if i == 23 {
        return 11400714819323198485;
    }
    return 1;
}
fn tve_spot() -> u64 {
    let kk = 18446744073709551615 - 999999999999;
    let n = 0;
    let i = 0;
    while i < 24 fuel 24 {
        let p = tve_spv(i);
        let q = kk / p;
        let j = 0;
        while j < 7 fuel 7 {
            let g = 0;
            if j == 1 {
                g = 1;
            } else if j == 2 {
                g = wsub(q, 1);
            } else if j == 3 {
                g = q;
            } else if j == 4 {
                g = wadd(q, 1);
            } else if j == 5 {
                g = 18446744073709551615;
            } else if j == 6 {
                g = wmul(q, 2);
            }
            let lhs = g <= q;
            let rhs = mulhi(g, p) == 0 && wmul(g, p) <= kk;
            if lhs != rhs {
                return 0;
            }
            // L2: mulhi == 0 iff the product divides back
            let fits = wmul(g, p) / p == g;
            if (mulhi(g, p) == 0) != fits {
                return 0;
            }
            n = wadd(n, 2);
            j = j + 1;
        }
        i = i + 1;
    }
    // L3 at the scale: the largest quotient is below the sentinel
    if (kk + 999999999999) / 1000000000000 >= 18446744073709551615 || 18446744073709551615 / 2 >= 18446744073709551615 {
        return 0;
    }
    return wadd(n, 1);
}
