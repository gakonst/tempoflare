// tvx paths (prefix tvp_): depth-first enumeration of the decisions a
// function's two runs make, replayed from the start for every path (the
// x86 side runs first, then the source side, on the same decisions).
// tvp_decide(p) gives predicate p's value on the current path: a
// constant, a predicate already decided on this path or implied by the
// path's facts (equal/less facts on the same pair of terms, constant
// bounds on a term) returns that value; otherwise it is a new decision,
// 1 first and 0 on backtrack. tvp_next moves to the next path.

const TVP_DV = 4096;
const TVP_FH = 65536;
const TVP_FMASK = 65535;

var tvp_dv: [u64; TVP_DV];   // decision values on the current path
var tvp_dp: [u64; TVP_DV];   // decided predicates (positive base)
var tvp_ndv: u64;            // decisions recorded
var tvp_fi: u64;             // next decision index on this run
var tvp_nondet: u64;         // a replay asked a different predicate
var tvp_ovf: u64;            // decision budget exceeded
var tvp_npaths: u64;         // paths finished for this function

// Facts of this path: predicate base -> value (gen-stamped hash map), and
// constant bounds per term lo..hi.
var tvp_fk: [u64; TVP_FH];
var tvp_fv: [u64; TVP_FH];
var tvp_fg: [u64; TVP_FH];
var tvp_bk: [u64; TVP_FH];
var tvp_blo: [u64; TVP_FH];
var tvp_bhi: [u64; TVP_FH];
var tvp_bg: [u64; TVP_FH];
var tvp_gen: u64;
// the facts of this path in order (for the feasibility check)
var tvp_lp: [u64; TVP_DV];
var tvp_lv: [u64; TVP_DV];
var tvp_nl: u64;
// assumptions made on this path (checker facts, see tvp_assume)
var tvp_nassume: u64;

// Start a function: no decisions yet.
fn tvp_fn_begin() -> u64 {
    tvp_ndv = 0;
    tvp_fi = 0;
    tvp_nondet = 0;
    tvp_ovf = 0;
    tvp_npaths = 0;
    return 0;
}

// Start a run of the current path.
fn tvp_path_begin() -> u64 {
    tvp_fi = 0;
    tvp_gen = wadd(tvp_gen, 1);
    tvp_nl = 0;
    tvp_nprop = 0;
    tvp_nassume = 0;
    return 0;
}

// Next path: 1 if there is one (the last decision valued 1 becomes 0 and
// the later ones are dropped), 0 when all are done.
fn tvp_next() -> u64 {
    tvp_npaths = wadd(tvp_npaths, 1);
    let n = tvp_ndv;
    if n > TVP_DV {
        return 0;
    }
    let q = 0;
    while q < TVP_DV fuel TVP_DV {
        if n == 0 || n > TVP_DV {
            break;
        }
        let i = n - 1;
        if tvp_dv[i] == 1 {
            tvp_dv[i] = 0;
            tvp_ndv = n;
            return 1;
        }
        n = i;
        q = q + 1;
    }
    tvp_ndv = 0;
    return 0;
}

fn tvp_fslot(b: u64) -> u64 {
    let h = wmul(wadd(b, 0x9e3779b97f4a7c15), 0xff51afd7ed558ccd);
    return (h >> 40) & TVP_FMASK;
}

// The value of predicate base b on this path: 0, 1, or 2 (unknown).
fn tvp_fget(b: u64) -> u64 {
    let i = tvp_fslot(b);
    let q = 0;
    while q < 64 fuel 64 {
        if tvp_fg[i] != tvp_gen {
            return 2;
        }
        if tvp_fk[i] == b {
            return tvp_fv[i];
        }
        i = (i + 1) & TVP_FMASK;
        q = q + 1;
    }
    return 2;
}

fn tvp_fset(b: u64, v: u64) -> u64 {
    let i = tvp_fslot(b);
    let q = 0;
    while q < 64 fuel 64 {
        if tvp_fg[i] != tvp_gen || tvp_fk[i] == b {
            tvp_fg[i] = tvp_gen;
            tvp_fk[i] = b;
            tvp_fv[i] = v;
            let n = tvp_nl;
            if n < TVP_DV {
                tvp_lp[n] = b;
                tvp_lv[n] = v;
                tvp_nl = n + 1;
            }
            return 0;
        }
        i = (i + 1) & TVP_FMASK;
        q = q + 1;
    }
    tvp_ovf = 1;
    return 0;
}

// Bounds of term t on this path: slot of t, set up as [0, max] if new.
fn tvp_bslot(t: u64) -> u64 {
    let i = tvp_fslot(wadd(t, 0x5555));
    let q = 0;
    while q < 64 fuel 64 {
        if tvp_bg[i] != tvp_gen {
            tvp_bg[i] = tvp_gen;
            tvp_bk[i] = t;
            tvp_blo[i] = 0;
            tvp_bhi[i] = TVT_MAXK;
            return i;
        }
        if tvp_bk[i] == t {
            return i;
        }
        i = (i + 1) & TVP_FMASK;
        q = q + 1;
    }
    return TVP_FH;
}

fn tvp_lo0(t: u64) -> u64 {
    if tvt_isk(t) {
        return tvt_kval(t);
    }
    let i = tvp_bslot(t);
    if i >= TVP_FH {
        return 0;
    }
    return tvp_blo[i];
}

fn tvp_hi0(t: u64) -> u64 {
    if tvt_isk(t) {
        return tvt_kval(t);
    }
    let k = tvt_kind(t);
    let i = tvp_bslot(t);
    if i >= TVP_FH {
        return TVT_MAXK;
    }
    let h = tvp_bhi[i];
    // structural bounds
    if k == TVK_BOOL && h > 1 {
        h = 1;
    }
    if k == TVK_AND && tvt_isk(tvt_tb(t)) && h > tvt_kval(tvt_tb(t)) {
        h = tvt_kval(tvt_tb(t));
    }
    if k == TVK_VAR && tvt_ta(t) == TVV_LOAD {
        let sz = tvt_tb(t) & 15;
        if sz == 1 && h > 255 {
            h = 255;
        }
        if sz == 2 && h > 65535 {
            h = 65535;
        }
        if sz == 4 && h > 0xffffffff {
            h = 0xffffffff;
        }
    }
    if k == TVK_SHR && tvt_isk(tvt_tb(t)) {
        let s = tvt_kval(tvt_tb(t));
        if s >= 1 && s <= 63 && h > (TVT_MAXK >> s) {
            h = TVT_MAXK >> s;
        }
        // through the operand's own recorded bound
        let j = tvp_bslot(tvt_ta(t));
        if s <= 63 && j < TVP_FH && h > (tvp_bhi[j] >> s) {
            h = tvp_bhi[j] >> s;
        }
    }
    return h;
}

// Bounds of t, through a linear form c * x + k of one atom (|c| < 2^32)
// when it cannot wrap; tvp_l2/tvp_h2 hold them (0, max when none).
var tvp_l2: u64;
var tvp_h2: u64;
fn tvp_linb(t: u64) -> u64 {
    tvp_l2 = 0;
    tvp_h2 = TVT_MAXK;
    if tvt_kind(t) != TVK_LIN || tvt_isk(tvt_tc(t)) == 0 {
        return 0;
    }
    let x = tvt_tb(t);
    let c = tvt_ta(t);
    let k = tvt_kval(tvt_tc(t));
    let xl = tvp_lo0(x);
    let xh = tvp_hi0(x);
    if xl > xh {
        return 0;
    }
    if c == 1 && k > 0x8000000000000000 {
        // x - m with m = -k: no wrap when x >= m
        let m1 = wsub(0, k);
        if xl >= m1 {
            tvp_l2 = xl - m1;
            tvp_h2 = wsub(xh, m1);
            return 0;
        }
    }
    if c >= 1 && c < 4294967296 {
        if xh <= (TVT_MAXK - k) / c {
            tvp_l2 = wadd(wmul(xl, c), k);
            tvp_h2 = wadd(wmul(xh, c), k);
        }
        return 0;
    }
    let m = wsub(0, c);
    if m >= 1 && m < 4294967296 && xh <= k / m {
        tvp_l2 = wsub(k, wmul(xh, m));
        tvp_h2 = wsub(k, wmul(xl, m));
    }
    return 0;
}

fn tvp_lo(t: u64) -> u64 {
    let lo = tvp_lo0(t);
    tvp_linb(t);
    if tvp_l2 > lo {
        lo = tvp_l2;
    }
    return lo;
}

fn tvp_hi(t: u64) -> u64 {
    let hi = tvp_hi0(t);
    tvp_linb(t);
    if tvp_h2 < hi {
        hi = tvp_h2;
    }
    return hi;
}

// Record that atom t lies in lo..hi (intersected with what is known).
fn tvp_bound(t: u64, lo: u64, hi: u64) -> u64 {
    if tvt_isk(t) {
        return 0;
    }
    let i = tvp_bslot(t);
    if i >= TVP_FH {
        return 0;
    }
    if lo > tvp_blo[i] {
        tvp_blo[i] = lo;
    }
    if hi < tvp_bhi[i] {
        tvp_bhi[i] = hi;
    }
    return 0;
}

// If d is x + k (one atom with coefficient 1), x; else 0 (with tvp_dk = k).
var tvp_dk: u64;
fn tvp_offatom(d: u64) -> u64 {
    tvp_dk = 0;
    if tvt_kind(d) == TVK_LIN && tvt_ta(d) == 1 && tvt_isk(tvt_tc(d)) {
        tvp_dk = tvt_kval(tvt_tc(d));
        return tvt_tb(d);
    }
    if tvt_kind(d) == TVK_LIN && tvt_ta(d) == TVT_MAXK && tvt_isk(tvt_tc(d)) {
        // -x + k == 0 <=> x - k == 0
        tvp_dk = wsub(0, tvt_kval(tvt_tc(d)));
        return tvt_tb(d);
    }
    if tvt_kind(d) != TVK_LIN && tvt_kind(d) != TVK_CONST {
        return d;
    }
    return 0;
}

// Implied value of base predicate b from this path's facts: 0, 1 or 2.
fn tvp_derive(b: u64) -> u64 {
    let k = tvt_kind(b);
    if k == TVK_ULT {
        let x = tvt_ta(b);
        let y = tvt_tb(b);
        if tvp_hi(x) < tvp_lo(y) {
            return 1;
        }
        if tvp_lo(x) >= tvp_hi(y) {
            return 0;
        }
        let r = tvp_fget(tvt_ult(y, x));
        if r == 1 {
            return 0;
        }
        let e = tvp_fget(tvt_eq(x, y));
        if e == 1 {
            return 0;
        }
        if r == 0 && e == 0 {
            return 1;
        }
        return 2;
    }
    if k == TVK_EQ {
        let d = tvt_ta(b);
        let x = tvp_offatom(d);
        if x != 0 {
            // x + dk == 0 <=> x == -dk
            let v = wsub(0, tvp_dk);
            if v < tvp_lo(x) || v > tvp_hi(x) {
                return 0;
            }
            if tvp_lo(x) == v && tvp_hi(x) == v {
                return 1;
            }
        }
        return 2;
    }
    return 2;
}

// Learn base predicate b = v: its bounds.
fn tvp_learn(b: u64, v: u64) -> u64 {
    tvp_fset(b, v);
    return tvp_lbounds(b, v);
}

// Re-apply every fact's bounds (a later fact may tighten an earlier one's
// operands): 2 rounds.
var tvp_nprop: u64;
fn tvp_propagate() -> u64 {
    let r = 0;
    while r < 2 fuel 2 {
        let n = tvp_nl;
        let i = 0;
        while i < n && i < TVP_DV fuel TVP_DV {
            tvp_lbounds(tvp_lp[i], tvp_lv[i]);
            i = i + 1;
        }
        r = r + 1;
    }
    tvp_nprop = tvp_nl;
    return 0;
}

// The bounds base predicate b = v gives.
fn tvp_lbounds(b: u64, v: u64) -> u64 {
    let k = tvt_kind(b);
    if k == TVK_ULT {
        let x = tvt_ta(b);
        let y = tvt_tb(b);
        if tvt_isk(y) {
            let c = tvt_kval(y);
            if v == 1 && c > 0 {
                tvp_bound(x, 0, c - 1);
            }
            if v == 0 {
                tvp_bound(x, c, TVT_MAXK);
            }
        }
        if tvt_isk(x) {
            let c = tvt_kval(x);
            if v == 1 && c < TVT_MAXK {
                tvp_bound(y, c + 1, TVT_MAXK);
            }
            if v == 0 {
                tvp_bound(y, 0, c);
            }
        }
        // x < y implies hi(x) < hi(y), lo(y) > lo(x)
        if v == 1 && !tvt_isk(x) && !tvt_isk(y) {
            let hy = tvp_hi(y);
            if hy > 0 {
                tvp_bound(x, 0, hy - 1);
            }
            let lx = tvp_lo(x);
            if lx < TVT_MAXK {
                tvp_bound(y, lx + 1, TVT_MAXK);
            }
        }
        if v == 0 && !tvt_isk(x) && !tvt_isk(y) {
            tvp_bound(x, tvp_lo(y), TVT_MAXK);
            tvp_bound(y, 0, tvp_hi(x));
        }
    }
    if k == TVK_EQ {
        let x = tvp_offatom(tvt_ta(b));
        if x != 0 {
            let c = wsub(0, tvp_dk);
            if v == 1 {
                tvp_bound(x, c, c);
            } else {
                // x != c trims an end of x's range at c
                let lo = tvp_lo0(x);
                let hi = tvp_hi0(x);
                if lo == c && c < TVT_MAXK {
                    tvp_bound(x, c + 1, TVT_MAXK);
                }
                if hi == c && c > 0 {
                    tvp_bound(x, 0, c - 1);
                }
            }
        }
    }
    return 0;
}

// The value of p if this path already settles it: 0, 1 or 2 (unknown).
fn tvp_known(p: u64) -> u64 {
    if p == 0 || p == 1 {
        return p;
    }
    let b = tvt_pbase(p);
    let n = tvt_isneg(p);
    let v = tvp_fget(b);
    if v == 2 {
        v = tvp_derive(b);
        if v == 2 && tvp_nprop != tvp_nl {
            tvp_propagate();
            v = tvp_derive(b);
        }
        if v != 2 {
            tvp_learn(b, v);
        }
    }
    if v == 2 {
        return 2;
    }
    return v ^ n;
}

// Record p as holding on this path without a decision (a checker fact).
fn tvp_assume(p: u64) -> u64 {
    if p == 0 || p == 1 {
        return 0;
    }
    tvp_nassume = wadd(tvp_nassume, 1);
    let b = tvt_pbase(p);
    tvp_learn(b, 1 ^ tvt_isneg(p));
    return 0;
}

// p's value on this path (forking if new).
fn tvp_decide(p: u64) -> u64 {
    let v = tvp_known(p);
    if v != 2 {
        return v;
    }
    let b = tvt_pbase(p);
    let n = tvt_isneg(p);
    let f = tvp_fi;
    if f >= TVP_DV - 1 {
        tvp_ovf = 1;
        return 0;
    }
    if f < tvp_ndv {
        if tvp_dp[f] != b {
            tvp_nondet = 1;
        }
        v = tvp_dv[f];
    } else {
        tvp_dp[f] = b;
        tvp_dv[f] = 1;
        tvp_ndv = f + 1;
        v = 1;
    }
    tvp_fi = f + 1;
    tvp_learn(b, v);
    return v ^ n;
}

// Is this path infeasible: a fact its later facts' bounds contradict?
fn tvp_infeasible() -> u64 {
    tvp_propagate();
    let n = tvp_nl;
    let i = 0;
    while i < n && i < TVP_DV fuel TVP_DV {
        let b = tvp_lp[i];
        let v = tvp_lv[i];
        let k = tvt_kind(b);
        if k == TVK_ULT {
            let x = tvt_ta(b);
            let y = tvt_tb(b);
            if v == 1 && tvp_lo(x) >= tvp_hi(y) {
                return 1;
            }
            if v == 0 && tvp_hi(x) < tvp_lo(y) {
                return 1;
            }
        }
        if k == TVK_EQ {
            let x = tvp_offatom(tvt_ta(b));
            if x != 0 {
                let c = wsub(0, tvp_dk);
                if v == 1 && (c < tvp_lo(x) || c > tvp_hi(x)) {
                    return 1;
                }
                if v == 0 && tvp_lo(x) == c && tvp_hi(x) == c {
                    return 1;
                }
            }
        }
        i = i + 1;
    }
    return 0;
}

// Is base predicate b among the path's first n facts?
fn tvp_among(b: u64, n: u64) -> u64 {
    let i = 0;
    while i < n && i < TVP_DV fuel TVP_DV {
        if tvp_lp[i] == b {
            return 1;
        }
        i = i + 1;
    }
    return 0;
}

// Print the current path's decisions: a 1 or 0 per fork, '-' if none.
fn tvp_put_path() -> u64 {
    let n = tvp_ndv;
    if n == 0 {
        put('-');
        return 0;
    }
    let i = 0;
    while i < n && i < TVP_DV fuel TVP_DV {
        put('0' + (tvp_dv[i] & 1));
        i = i + 1;
    }
    return 0;
}

