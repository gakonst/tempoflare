// tl0c region facts (docs/ARCHITECTURE.md, "Region facts"): raw memory
// sites (load64, store64, load8, store8) proven inside a mapped region, so
// code over arena and global memory can be checked without rewriting it.
//
// Every address expression gets a form next to its interval (rg_xk):
//
//     RG_NONE    nothing known
//     RG_AVAIL   value = some base whose bytes [base, base + L) are mapped,
//                plus an offset, with rg_xv = L - offset bytes left: an
//                arena_alloc(n) result (n >= lo(n); arena_alloc traps past
//                the arena's end), a global array's address, or one of
//                these plus a proven offset
//     RG_PARAM   value = parameter rg_xr of this function plus an offset
//                at most rg_xv; the function then requires that parameter
//                to have rg_xv + width bytes mapped (rg_req), a summary
//                every call site proves (from its own avail, or as a
//                requirement on its own parameter), bottom-up over the
//                call graph
//
//     RG_SPAN    value = parameter p of an @span(p, n) function plus an
//                offset at most rg_xv and at least rg_xl, with [p, p + n) mapped and n the
//                stable local rg_xr (typed spans, below); a scaled span
//                (@span(p, n * K)) has K * n bytes mapped and rg_xr =
//                rg_senc(n, K), so every copy of a form keeps its scale
//
// A + the interval prover cannot prove whose base is such a parameter
// becomes an overflow need instead (rg_ovf): each call proves it by the
// argument's interval (p <= 2^64 - 1 - k), its region, or as the same need
// on its own parameter.
//
// Forms live only on stable locals: a parameter the body never assigns, or
// a let name the body never assigns whose declarations' scopes are
// disjoint (declared once, or once in each of sibling blocks such as an
// if's two branches), so a form never goes stale: at any use the name
// means the last let walked, set by rg_let. A let inside the scope of an
// earlier let of the same name (a shadow, in the same block or a nested
// one) makes the name unstable. Parameters get forms only in a function that is not on a call
// cycle and whose name is never used as a value (call2 targets have
// callers the call graph does not see). Every mapped region lies below
// 2^47, so p + k inside p's region does not overflow either: when the
// interval prover cannot prove that +, the region does (or it becomes a
// requirement). A site that needs more than the form gives stays a raw
// site (or, at a call, an unproven site).
const RG_NONE = 0;
const RG_AVAIL = 1;
const RG_PARAM = 2;
const RG_SPAN = 3;
const RG_PMAX = 8;
const RG_PLIST = 64;
// The expression form of the last sf_expr / sf_unary result.
var rg_xk: u64;
var rg_xv: u64;
var rg_xr: u64;
// RG_SPAN only: the offset is at least rg_xl (rg_xl <= rg_xv), so a - c
// with c <= rg_xl stays at or above the span base.
var rg_xl: u64;
// Per symbol, valid while rg_sep[s] == rg_ep: assignments + lets in the
// current function, parameter index + 1; a stable local's form while
// rg_fep[s] == rg_ep.
var rg_ep: u64;
var rg_sep: [u64; SYM_CAP];
var rg_cnt: [u64; SYM_CAP];
var rg_par: [u64; SYM_CAP];
var rg_fep: [u64; SYM_CAP];
var rg_fk: [u8; SYM_CAP];
var rg_fv: [u64; SYM_CAP];
var rg_fr: [u64; SYM_CAP];
var rg_fl: [u64; SYM_CAP];
// Per symbol, valid while rg_sep[s] == rg_ep (rg_begin): whether a let of
// it was counted, and the last such let's brace depth and block (rg_bk at
// that depth when it was declared). Block ids are unique over the run;
// rg_bk holds the open block at each depth while rg_begin scans.
const RG_DMAX = 4096;
var rg_hl: [u8; SYM_CAP];
var rg_ld: [u64; SYM_CAP];
var rg_lb: [u64; SYM_CAP];
var rg_bk: [u64; RG_DMAX];
var rg_nbk: u64;
// Per function (fl_*): bytes each of its first RG_PMAX parameters must
// have mapped (0: none), and whether its name is used as a value.
var rg_req: [u64; 524288];
// Per function and parameter: the largest addend a + of it needs to not
// overflow (0: none), which a call proves by the argument's interval, its
// region, or as the same need on its own parameter.
var rg_ovf: [u64; 524288];
var rg_addr: [u8; SF_FN];
// Per function: whether a caller the checker does not check (@trusted, a
// @legacy file's) calls it, or nothing in the program does (an entry
// point); then the sites it proved by a requirement on its own parameters
// (rg_nd) and the first one's line (rg_dl). An open function's requirement
// is never proven by its callers, so rg_close counts those sites unproven.
var rg_open: [u8; SF_FN];
var rg_inc: [u8; SF_FN];
var rg_nd: [u64; SF_FN];
var rg_dl: [u64; SF_FN];
// Per function: the bytes every return value has mapped (0: unknown),
// a summary its callers' results get; and, while walking one, the least
// so far (rg_rmin) or that a return had no region (rg_rbad).
var rg_ret: [u64; SF_FN];
var rg_rmin: u64;
var rg_rbad: u64;
// Arguments' forms, beside safety.tl's argument stack.
var rg_ak: [u64; SF_ARGS];
var rg_av: [u64; SF_ARGS];
var rg_ar: [u64; SF_ARGS];
// Each argument's first token (sub-span calls, rg_subspan_ok).
var rg_at: [u64; SF_ARGS];
// The current function's @span(return, n): 0 none, 1 a constant length
// rg_crv, 2 the parameter symbol rg_crv.
var rg_crk: u64;
var rg_crv: u64;
// Its scale K when rg_crk is 2 and the length is "n * K" (else 1).
var rg_crs: u64;
// Counts for the report.
var rg_nraw: u64;
var rg_nspan: u64;
var rg_nspc: u64;
// @span(...)'s first token per function name (0: none), while parsing.
var rg_spn: [u64; SYM_CAP];
var rg_pspan: u64;
// @span0(...)'s first token per function name (0: none), the pending one
// while parsing, and per symbol the epoch in which it is a @span0
// parameter of the walked function (rg_z0ep) with its byte count (rg_z0k).
var rg_sp0: [u64; SYM_CAP];
var rg_psp0: u64;
var rg_z0ep: [u64; SYM_CAP];
var rg_z0k: [u64; SYM_CAP];
var rg_nadd: u64;
var rg_ncall: u64;

// An RG_SPAN form's length: the stable local n alone (K = 1), or n and
// its scale K (2 to RG_SMAX) as K * SYM_CAP + n. rg_sn and rg_sk read
// them back; a value no rg_senc made fails.
@total fn rg_senc(n: u64, k: u64) -> u64 {
    if n >= SYM_CAP || k == 0 || k > RG_SMAX {
        fail_at(1, 0);
    }
    if k == 1 {
        return n;
    }
    return k * SYM_CAP + n;
}

@total fn rg_sn(r: u64) -> u64 {
    if r >= (RG_SMAX + 1) * SYM_CAP {
        fail_at(1, 0);
    }
    return r % SYM_CAP;
}

@total fn rg_sk(r: u64) -> u64 {
    if r >= (RG_SMAX + 1) * SYM_CAP {
        fail_at(1, 0);
    }
    if r < SYM_CAP {
        return 1;
    }
    return r / SYM_CAP;
}

// The bytes an RG_SPAN form of length r has at least: K times n's lower
// bound (a mapped region lies below 2^47, so a larger bound is a path
// that never runs and 2^47 is as good).
@total fn rg_slo(r: u64) -> u64 {
    let lo = sf_vlo[rg_sn(r)];
    if lo > SF_ADDR_TOP {
        lo = SF_ADDR_TOP;
    }
    return lo * rg_sk(r);
}

@total fn rg_none() -> u64 {
    rg_xk = RG_NONE;
    rg_xv = 0;
    rg_xl = 0;
    rg_xr = 0;
    return 0;
}

// Once per program, after sf_graph: functions whose name appears as a
// value (not followed by "(") are address-taken.
@total fn rg_scan_addr() -> u64 {
    let t = 0;
    while t < t0_n_tok fuel MAX_TOK {
        // (the name in a "unitless NAME" item is no value: tl0c/units.tl)
        if tok_kind[t] == TK_IDENT && sf_isp(t + 1, P_LP) == 0 && un_esc_name(t) == 0 {
            let s = tok_val[t];
            if s < SYM_CAP {
                // A function's index + 1, or 0.
                let f = sf_fi[s];
                if f > SF_FN {
                    fail_at(1, 0);
                }
                if f != 0 {
                    rg_addr[f - 1] = 1;
                }
            }
        }
        t = t + 1;
    }
    let i = 0;
    while i < n_fl fuel SF_FN {
        // Function i's edges are sf_edge[sf_ef[i]..][..sf_en[i]].
        let e0 = sf_ef[i];
        let ne = sf_en[i];
        if e0 > SF_MAXE || ne > SF_MAXE {
            fail_at(1, 0);
        }
        let k = 0;
        while k < ne fuel SF_MAXE {
            let q = e0 + k;
            if q >= SF_MAXE {
                fail_at(1, 0);
            }
            let j = sf_edge[q];
            if j >= SF_FN {
                fail_at(1, 0);
            }
            rg_inc[j] = 1;
            if sf_is_checked(i) == 0 {
                rg_open[j] = 1;
            }
            k = k + 1;
        }
        i = i + 1;
    }
    i = 0;
    while i < n_fl fuel SF_FN {
        if rg_inc[i] == 0 {
            rg_open[i] = 1;
        }
        i = i + 1;
    }
    return 0;
}

// A site of function sf_cur just proven by a requirement on one of its
// parameters (which its callers then prove).
@total fn rg_defer() -> u64 {
    if sf_quiet || sf_infer {
        return 0;
    }
    let c = sf_cur;
    if c >= SF_FN {
        fail_at(1, 0);
    }
    let n = rg_nd[c];
    if n == 0 {
        let t = tp;
        if t == 0 || t > MAX_TOK {
            fail_at(1, 0);
        }
        rg_dl[c] = tok_line[t - 1];
    }
    if n >= T0_U64_MAX {
        fail_at(1, 0);
    }
    rg_nd[c] = n + 1;
    return 0;
}

// After every walk: a checked open function's sites proven by requirements
// are unproven (error 65 at the first), since some caller never proves
// them. (Inference, sf_infer, keeps an unchecked function with such sites
// only when every caller is itself inferred.)
@total fn rg_close() -> u64 {
    let i = 0;
    while i < n_fl fuel SF_FN {
        if rg_open[i] && rg_nd[i] != 0 && sf_is_checked(i) {
            let nu = sf_nun[i];
            let nd = rg_nd[i];
            if nu >= SF_INF || nd >= SF_INF {
                fail_at(1, 0);
            }
            sf_nun[i] = nu + nd;
            sf_viol(65, rg_dl[i]);
        }
        i = i + 1;
    }
    return 0;
}

@total fn rg_bump(s: u64) -> u64 {
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    if rg_sep[s] != rg_ep {
        rg_sep[s] = rg_ep;
        rg_cnt[s] = 0;
        rg_par[s] = 0;
        rg_hl[s] = 0;
    }
    let ic1 = rg_cnt[s];
    if ic1 >= T0_U64_MAX {
        fail_at(1, 0);
    }
    rg_cnt[s] = ic1 + 1;
    return 0;
}

// Before function i's parameters: a new epoch, and every name the body
// assigns or declares counted.
@total fn rg_begin(i: u64) -> u64 {
    let ic1 = rg_ep;
    if ic1 >= T0_U64_MAX {
        fail_at(1, 0);
    }
    rg_ep = ic1 + 1;
    rg_none();
    rg_rmin = T0_U64_MAX;
    rg_rbad = 0;
    rg_crk = 0;
    rg_crv = 0;
    rg_crs = 1;
    if i >= SF_FN {
        fail_at(1, 0);
    }
    let t = sf_bs[i];
    let e = sf_be[i];
    let d = 0;
    rg_newbk(0);
    while t < e fuel MAX_TOK {
        if sf_isp(t, P_LB) {
            if d >= T0_U64_MAX {
                fail_at(1, 0);
            }
            d = d + 1;
            rg_newbk(d);
        } else if sf_isp(t, P_RB) && d > 0 {
            d = d - 1;
        }
        if tok_kind[t] == TK_IDENT && t > 0 {
            if sf_iskw(t - 1, S_LET) {
                rg_letc(tok_val[t], d);
            } else if sf_isp(t + 1, P_EQ) && !sf_isp(t - 1, P_DOT) {
                rg_bump(tok_val[t]);
            }
        }
        t = t + 1;
    }
    return 0;
}

// A block opens at brace depth d (rg_begin).
@total fn rg_newbk(d: u64) -> u64 {
    let ic1 = rg_nbk;
    if ic1 >= T0_U64_MAX {
        fail_at(1, 0);
    }
    rg_nbk = ic1 + 1;
    if d < RG_DMAX {
        rg_bk[d] = rg_nbk;
    }
    return 0;
}

// "let s" at brace depth d (rg_begin): counted once for all its lets
// whose scopes are disjoint, and again for one inside the last let's
// scope (its block still open), which keeps s unstable from then on. A
// depth past RG_DMAX counts as inside.
@total fn rg_letc(s: u64, d: u64) -> u64 {
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    if rg_sep[s] == rg_ep && rg_hl[s] != 0 {
        let ld = rg_ld[s];
        let open = 1;
        if d < RG_DMAX && ld < RG_DMAX {
            if d < ld || rg_bk[ld] != rg_lb[s] {
                open = 0;
            }
        }
        if open {
            rg_bump(s);
        }
    } else {
        rg_bump(s);
        rg_hl[s] = 1;
    }
    rg_ld[s] = d;
    rg_lb[s] = 0;
    if d < RG_DMAX {
        rg_lb[s] = rg_bk[d];
    }
    return 0;
}

// Parameter p, the k-th, of function i.
fn rg_param(i: u64, p: u64, k: u64) -> u64 {
    if p >= SYM_CAP {
        fail_at(1, 0);
    }
    if rg_sep[p] != rg_ep {
        rg_sep[p] = rg_ep;
        rg_cnt[p] = 0;
    }
    if k >= T0_U64_MAX {
        fail_at(1, 0);
    }
    rg_par[p] = k + 1;
    if i >= SF_FN {
        fail_at(1, 0);
    }
    let fs = fl_sym[i];
    if fs >= SYM_CAP {
        fail_at(1, 0);
    }
    if k < RG_PMAX && rg_cnt[p] == 0 && sf_cyc[i] == 0 && rg_addr[i] == 0 && (sf_attr[fs] & SF_A_TRUSTED) == 0 {
        rg_fep[p] = rg_ep;
        rg_fk[p] = RG_PARAM;
        rg_fv[p] = 0;
        rg_fl[p] = 0;
        rg_fr[p] = k;
    }
    return 0;
}

// A read-only file mmap (safety.tl sf_mmap_ro) whose call's name is
// token rg_mmt (0: none) and whose length is the stable local rg_mms;
// the tokens of the let initializer rg_let is given (rg_lls to the ";" at
// rg_lle); per symbol, the epoch in which its form is such a mapping's
// (rg_fcd), a span only while its value is known below 2^47 (rg_name).
var rg_mmt: u64;
var rg_mms: u64;
var rg_lls: u64;
var rg_lle: u64;
var rg_fcd: [u64; SYM_CAP];

// The read-only file mmap whose name is token t, s its length's symbol.
@total fn rg_mmap(t: u64, s: u64) -> u64 {
    rg_none();
    if rg_stable(s) {
        rg_mmt = t;
        rg_mms = s;
    }
    return 0;
}

// "let n = <expr>;" just walked, its form in rg_x*. A let with no form
// clears the one an earlier let of n (in a disjoint scope) left. A let
// whose whole initializer is a read-only file mmap of a stable length m
// (rg_mmap) gives n the form of a span of m bytes that holds only where
// n is known below 2^47: an error return (-errno) lies above.
@total fn rg_let(n: u64) -> u64 {
    if n >= SYM_CAP {
        fail_at(1, 0);
    }
    rg_fep[n] = 0;
    rg_fcd[n] = 0;
    let mt = rg_mmt;
    rg_mmt = 0;
    if mt != 0 && mt == rg_lls && mt < MAX_TOK - 1 && sf_match(mt + 1) + 1 == rg_lle && rg_xk == RG_NONE && rg_sep[n] == rg_ep && rg_cnt[n] == 1 && rg_par[n] == 0 && rg_stable(rg_mms) {
        rg_fep[n] = rg_ep;
        rg_fcd[n] = rg_ep;
        rg_fk[n] = RG_SPAN;
        rg_fv[n] = 0;
        rg_fr[n] = rg_mms;
        rg_fl[n] = 0;
        return 0;
    }
    if rg_xk != RG_NONE && rg_sep[n] == rg_ep && rg_cnt[n] == 1 && rg_par[n] == 0 {
        rg_fep[n] = rg_ep;
        let xk = rg_xk;
        if xk > 255 {
            fail_at(1, 0);
        }
        rg_fk[n] = xk;
        rg_fv[n] = rg_xv;
        rg_fr[n] = rg_xr;
        rg_fl[n] = rg_xl;
    }
    return 0;
}

// A name as an expression.
@total fn rg_name(n: u64) -> u64 {
    rg_none();
    if n >= SYM_CAP {
        fail_at(1, 0);
    }
    if sf_loc[n] == 3 {
        // A span global (rg_gspans) the interval prover knows nonzero.
        let k = rg_gsp[n];
        if k != 0 && sf_vlo[n] != 0 && k <= SF_ADDR_TOP {
            sf_pv_gs(n);
            let c = rg_gcs[n];
            if c != 0 {
                // K times the cap global's value (fixed before g is
                // nonzero): a span of length K * c.
                if c > SYM_CAP || k > RG_SMAX {
                    return 0;
                }
                rg_xk = RG_SPAN;
                rg_xv = 0;
                rg_xr = rg_senc(c - 1, k);
                rg_xl = 0;
                return 0;
            }
            rg_xk = RG_AVAIL;
            rg_xv = k;
            rg_xl = 0;
        }
        return 0;
    }
    if sf_loc[n] != 0 {
        if rg_z0ep[n] == rg_ep && rg_ep != 0 && sf_vlo[n] != 0 && rg_stable(n) {
            // A @span0 parameter the interval prover knows nonzero: its
            // K bytes (rg_spans0).
            rg_xk = RG_AVAIL;
            rg_xv = rg_z0k[n];
            rg_xl = 0;
            return 0;
        }
        if rg_fep[n] == rg_ep && rg_ep != 0 && !(rg_fcd[n] == rg_ep && sf_vhi[n] >= SF_ADDR_TOP) {
            rg_xk = rg_fk[n];
            rg_xv = rg_fv[n];
            rg_xr = rg_fr[n];
            rg_xl = rg_fl[n];
        }
        return 0;
    }
    if gv_def[n] && ty_kind[gv_ty[n]] == TYK_ARR {
        rg_xk = RG_AVAIL;
        rg_xv = ty_size(gv_ty[n]);
        rg_xl = 0;
    }
    return 0;
}

// Whether s is a local of the walked function: not a global, even one
// the checker tracks like a local (sf_loc 3), which a call may store to.
@total fn rg_local(s: u64) -> u64 {
    if s >= SYM_CAP {
        return 0;
    }
    return sf_loc[s] != 0 && sf_loc[s] != 3;
}

// Whether local s holds one value for the rest of the function: a
// parameter the body never assigns, or a let it never assigns whose lets'
// scopes are disjoint (rg_letc; SF_NONE: no).
@total fn rg_stable(s: u64) -> u64 {
    if s >= SYM_CAP {
        return 0;
    }
    if !rg_local(s) || rg_sep[s] != rg_ep {
        return 0;
    }
    if rg_par[s] != 0 {
        return rg_cnt[s] == 0;
    }
    return rg_cnt[s] == 1;
}

// arena_alloc(n) with n at least lo, s n's local symbol or SF_NONE: a
// stable n makes the result a span of length n.
@total fn rg_arena(lo: u64, s: u64) -> u64 {
    rg_none();
    rg_xk = RG_AVAIL;
    rg_xv = lo;
    if rg_stable(s) {
        rg_xk = RG_SPAN;
        rg_xv = 0;
        rg_xr = s;
    }
    return 0;
}

// Whether the value of form rg_x* meets the current function's
// @span(return, n): n bytes mapped at it.
fn rg_rok() -> u64 {
    if sf_quiet || sf_infer {
        return 0;
    }
    if rg_crk == 1 {
        return rg_crv <= SF_ADDR_TOP && rg_has(rg_xk, rg_xv, rg_xr, rg_crv);
    }
    let n = rg_crv;
    if n >= SYM_CAP {
        fail_at(1, 0);
    }
    let k = rg_crs;
    if k == 0 || k > RG_SMAX {
        fail_at(1, 0);
    }
    // The base of a span of length m * K with n <= m and K >= k.
    if rg_xk == RG_SPAN && rg_xv == 0 && rg_sk(rg_xr) >= k {
        let m = rg_sn(rg_xr);
        if m == n || sf_rel(n, m) {
            return 1;
        }
    }
    // Scaled ("n * k"): n's upper bound times k.
    let h = sf_vhi[n];
    if h > SF_ADDR_TOP {
        return 0;
    }
    let hk = h * k;
    return hk <= SF_ADDR_TOP && rg_has(rg_xk, rg_xv, rg_xr, hk);
}

// "return <expr>;" at line just walked, its form in rg_x* (dv: the
// expression is a call that never returns; dead: the return follows a
// statement that leaves, so it is never reached and adds nothing to the
// function's return summary).
fn rg_return(line: u64, dv: u64, dead: u64) -> u64 {
    if dead != 0 {
        if rg_crk != 0 {
            sf_site(1, line);
        }
        return 0;
    }
    if rg_xk == RG_AVAIL {
        rg_rmin = sf_min(rg_rmin, rg_xv);
    } else if rg_xk == RG_SPAN {
        let lo = rg_slo(rg_xr);
        if lo > rg_xv {
            rg_rmin = sf_min(rg_rmin, lo - rg_xv);
        } else {
            rg_rbad = 1;
        }
    } else {
        rg_rbad = 1;
    }
    if rg_crk != 0 {
        sf_site(dv != 0 || rg_rok(), line);
    }
    return 0;
}

// A return with no value, or falling off the end, of a function with
// @span(return, n): an unproven site.
@total fn rg_rnone(line: u64) -> u64 {
    if rg_crk != 0 {
        sf_site(0, line);
    }
    return 0;
}

// After function i's body: its return summary. A function that declares
// @span(return, n) gives its callers the n bytes it declares, not the rest
// of the region its returns point into (a slot of a shared buffer would
// otherwise let a caller write into the next slot): a constant n caps the
// summary, and a parameter's n leaves none (rg_rcall gives the span).
fn rg_end(i: u64) -> u64 {
    if sf_quiet == 0 && sf_infer == 0 && rg_rbad == 0 && rg_rmin != T0_U64_MAX && sf_cyc[i] == 0 && rg_crk != 2 {
        if i >= SF_FN {
            fail_at(1, 0);
        }
        let m = rg_rmin;
        if rg_crk == 1 && rg_crv < m {
            m = rg_crv;
        }
        rg_ret[i] = m;
    }
    return 0;
}

// The result of a call of function j.
@total fn rg_result(j: u64) -> u64 {
    rg_none();
    if j >= SF_FN {
        fail_at(1, 0);
    }
    if sf_done[j] && rg_ret[j] != 0 {
        rg_xk = RG_AVAIL;
        rg_xv = rg_ret[j];
    }
    return 0;
}

// Function sf_cur needs parameter r to have n bytes mapped.
fn rg_need(r: u64, n: u64) -> u64 {
    let c = sf_cur;
    if c >= SF_FN || r >= 524288 {
        fail_at(1, 0);
    }
    let x = c * RG_PMAX + r;
    if x >= 524288 {
        fail_at(1, 0);
    }
    if rg_req[x] < n {
        rg_req[x] = n;
    }
    rg_defer();
    return 0;
}

// Whether a value of form (k, v, r) has w bytes mapped at it; a
// parameter's form becomes a requirement.
fn rg_has(k: u64, v: u64, r: u64, w: u64) -> u64 {
    if k == RG_AVAIL {
        return v >= w;
    }
    if k == RG_PARAM {
        if v > SF_ADDR_TOP || w > SF_ADDR_TOP {
            return 0;
        }
        rg_need(r, v + w);
        return 1;
    }
    if k == RG_SPAN {
        // The span's length here, as its guards narrowed it.
        if w > SF_ADDR_TOP {
            return 0;
        }
        if v > T0_U64_MAX - SF_ADDR_TOP {
            fail_at(1, 0);
        }
        return v + w <= rg_slo(r);
    }
    return 0;
}

// The right operand of a + at tokens t..e-1 as "x * K" or "K * x", x a
// local and K a number or const from 1 to RG_SMAX: x, with K in rg_mk
// (else SF_NONE). Its value is x's at the +, so a relation on x holds.
var rg_mk: u64;
@total fn rg_mul(t: u64, e: u64) -> u64 {
    rg_mk = 1;
    if t >= MAX_TOK - 3 || e != t + 3 || !sf_isp(t + 1, P_STAR) {
        return SF_NONE;
    }
    let x = t;
    let c = t + 2;
    if tok_kind[x] != TK_IDENT || !rg_local(tok_val[x]) {
        x = t + 2;
        c = t;
    }
    if tok_kind[x] != TK_IDENT || !rg_local(tok_val[x]) {
        return SF_NONE;
    }
    let k = 0;
    let cv = tok_val[c];
    if tok_kind[c] == TK_NUM {
        k = cv;
    } else if tok_kind[c] == TK_IDENT {
        if cv >= SYM_CAP {
            fail_at(1, 0);
        }
        if cn_def[cv] && !rg_local(cv) {
            k = cn_val[cv];
        }
    }
    if k == 0 || k > RG_SMAX {
        return SF_NONE;
    }
    rg_mk = k;
    return tok_val[x];
}

// a + b where a has form (lk, lv, lr) and b is at most bhi: sets rg_x*,
// and returns whether a + b stays inside a's region (so cannot overflow).
// bs: b's local when b is a local or "local * bk" (bk a constant), else
// SF_NONE.
@total fn rg_add(lk: u64, lv: u64, ll: u64, lr: u64, blo: u64, bhi: u64, bs: u64, bk: u64) -> u64 {
    rg_none();
    if lk == RG_CSTR {
        return rg_cs_add_ok(lv, lr, bs, bk);
    }
    if lk == RG_SPAN {
        // Off the base of a span of K * n bytes by bk * b, with b + d <= n
        // known and bk <= K: at least K * n - lv - K * b >= K * d - lv
        // bytes are left.
        let n = rg_sn(lr);
        let ks = rg_sk(lr);
        if bs != SF_NONE && bk >= 1 && bk <= ks {
            let d = sf_rel_max(bs, n);
            if d > 0 && d <= SF_ADDR_TOP {
                let dk = (d - 1) * ks;
                if dk > lv {
                    rg_xk = RG_AVAIL;
                    rg_xv = dk - lv;
                    return 1;
                }
            }
        }
        // The span's base is below 2^47, so a bounded offset cannot
        // overflow.
        if lv <= SF_ADDR_TOP && bhi <= SF_ADDR_TOP {
            rg_xk = RG_SPAN;
            rg_xv = lv + bhi;
            rg_xl = 0;
            if ll <= lv && blo <= bhi && ll <= SF_ADDR_TOP && blo <= SF_ADDR_TOP {
                rg_xl = ll + blo;
            }
            rg_xr = lr;
            return 1;
        }
        return 0;
    }
    if lk == RG_AVAIL && bhi <= lv {
        rg_xk = RG_AVAIL;
        rg_xv = lv - bhi;
        if ll <= SF_ADDR_TOP && blo <= SF_ADDR_TOP {
            rg_xl = ll + blo;
        }
        return 1;
    }
    if lk == RG_PARAM && lv <= SF_ADDR_TOP && bhi <= SF_ADDR_TOP {
        rg_xk = RG_PARAM;
        rg_xv = lv + bhi;
        rg_xr = lr;
        return 1;
    }
    return 0;
}

// a - b where a has form (lk, lv, ll, lr) and b is in [blo, bhi]: sets rg_x*,
// and returns whether a - b stays at or above the region base (so cannot
// underflow): an RG_SPAN or RG_AVAIL offset at least ll with bhi <= ll
// (RG_AVAIL then has blo more bytes left).
@total fn rg_sub(lk: u64, lv: u64, ll: u64, lr: u64, blo: u64, bhi: u64) -> u64 {
    rg_none();
    if lk == RG_SPAN && ll <= lv && blo <= bhi && bhi <= ll && blo <= lv {
        rg_xk = RG_SPAN;
        rg_xv = lv - blo;
        rg_xl = ll - bhi;
        rg_xr = lr;
        return 1;
    }
    if lk == RG_AVAIL && blo <= bhi && bhi <= ll && lv <= SF_ADDR_TOP && blo <= SF_ADDR_TOP {
        rg_xk = RG_AVAIL;
        rg_xv = lv + blo;
        rg_xl = ll - bhi;
        return 1;
    }
    return 0;
}

// After rg_sub returned 1, for a - the interval prover could not prove.
@total fn rg_sub_ok() -> u64 {
    if sf_quiet || sf_infer {
        return 0;
    }
    let ic1 = rg_nadd;
    if ic1 >= T0_U64_MAX {
        fail_at(1, 0);
    }
    rg_nadd = ic1 + 1;
    return 1;
}

// After rg_add, for a + the interval prover could not prove: proven when
// the sum stays in the region (a parameter's becomes a requirement).
@total fn rg_add_ok() -> u64 {
    if sf_quiet || sf_infer {
        return 0;
    }
    if rg_xk == RG_PARAM {
        if sf_cur > 524288 || rg_xr > 524288 {
            fail_at(1, 0);
        }
        let x = sf_cur * RG_PMAX + rg_xr;
        if x >= 524288 {
            fail_at(1, 0);
        }
        if rg_ovf[x] < rg_xv {
            rg_ovf[x] = rg_xv;
        }
        rg_defer();
    }
    if rg_xk != RG_NONE {
        let ic1 = rg_nadd;
        if ic1 >= T0_U64_MAX {
            fail_at(1, 0);
        }
        rg_nadd = ic1 + 1;
        return 1;
    }
    return 0;
}

// A raw access of w bytes at the argument at stack index a.
fn rg_raw(a: u64, w: u64) -> u64 {
    if sf_quiet || sf_infer {
        return 0;
    }
    if a >= SF_ARGS {
        fail_at(1, 0);
    }
    if rg_has(rg_ak[a], rg_av[a], rg_ar[a], w) {
        let ic1 = rg_nraw;
        if ic1 >= T0_U64_MAX {
            fail_at(1, 0);
        }
        rg_nraw = ic1 + 1;
        return 1;
    }
    return 0;
}

// Whether the argument at stack index a plus q cannot overflow.
@total fn rg_ovf_ok(a: u64, q: u64) -> u64 {
    if a >= SF_ARGS {
        fail_at(1, 0);
    }
    if sf_ash[a] <= T0_U64_MAX - q {
        return 1;
    }
    if rg_ak[a] == RG_AVAIL {
        // Mapped memory lies below 2^47.
        return q <= T0_U64_MAX - SF_ADDR_TOP;
    }
    if rg_ak[a] == RG_SPAN && rg_av[a] <= SF_ADDR_TOP {
        return q <= T0_U64_MAX - 2 * SF_ADDR_TOP;
    }
    if rg_ak[a] == RG_PARAM && rg_av[a] <= SF_ADDR_TOP && q <= SF_ADDR_TOP {
        let c = sf_cur;
        let r = rg_ar[a];
        let av = rg_av[a];
        if c >= SF_FN || r >= 524288 || av > SF_ADDR_TOP {
            fail_at(1, 0);
        }
        let x = c * RG_PMAX + r;
        if a >= SF_ARGS || x >= 524288 {
            fail_at(1, 0);
        }
        if rg_ovf[x] < av + q {
            rg_ovf[x] = av + q;
        }
        rg_defer();
        return 1;
    }
    return 0;
}

// A call of function j with na arguments from stack index base: each
// argument its requirement names must have that many bytes mapped, and
// each its overflow need names must take that addend.
fn rg_call(j: u64, base: u64, na: u64, line: u64) -> u64 {
    let k = 0;
    while k < na && k < RG_PMAX fuel RG_PMAX {
        if j >= 524288 / RG_PMAX {
            fail_at(1, 0);
        }
        let q = rg_req[j * RG_PMAX + k];
        if q != 0 {
            let a = base + k;
            if sf_quiet == 0 && sf_infer == 0 {
                let ic1 = rg_ncall;
                if ic1 >= T0_U64_MAX {
                    fail_at(1, 0);
                }
                rg_ncall = ic1 + 1;
            }
            if a >= SF_ARGS {
                fail_at(1, 0);
            }
            let okq = rg_has(rg_ak[a], rg_av[a], rg_ar[a], q);
            sf_pv_ur(j, okq);
            sf_sitek(okq, line, 17);
        }
        let o = rg_ovf[j * RG_PMAX + k];
        if o != 0 {
            if sf_quiet == 0 && sf_infer == 0 {
                let ic2 = rg_ncall;
                if ic2 >= T0_U64_MAX {
                    fail_at(1, 0);
                }
                rg_ncall = ic2 + 1;
            }
            let oko = rg_ovf_ok(base + k, o);
            sf_pv_ur(j, oko);
            sf_sitek(oko, line, 18);
        }
        k = k + 1;
    }
    rg_span_call(j, base, na, line);
    rg_span0_call(j, base, na, line);
    rg_cs_call(j, base, na, line);
    return 0;
}

var rg_txt: [u8; 160] = "region: \0 raw sites and \0 additions proven, \0 call sites checked, \0 functions with requirements\0, \0 of \0 span arguments proven\0\n\0";

@total fn rg_putw(w: u64) -> u64 {
    let i = 0;
    let k = 0;
    while k < w && i < 160 fuel 160 {
        if rg_txt[i] == 0 {
            k = k + 1;
        }
        i = i + 1;
    }
    while i < 160 && rg_txt[i] != 0 fuel 160 {
        put(rg_txt[i]);
        i = i + 1;
    }
    return 0;
}

@total fn rg_report() -> u64 {
    let nf = 0;
    let i = 0;
    while i < n_fl fuel SF_FN {
        if i >= SF_FN || nf >= SF_FN {
            fail_at(1, 0);
        }
        let x0 = i * RG_PMAX;
        if x0 >= 524288 {
            fail_at(1, 0);
        }
        let k = 0;
        let any = 0;
        while k < RG_PMAX fuel RG_PMAX {
            let x = x0 + k;
            if rg_req[x] != 0 || rg_ovf[x] != 0 {
                any = 1;
            }
            k = k + 1;
        }
        nf = nf + any;
        i = i + 1;
    }
    if rg_nraw == 0 && rg_nadd == 0 && rg_ncall == 0 {
        return 0;
    }
    rg_putw(0);
    put_num(rg_nraw);
    rg_putw(1);
    put_num(rg_nadd);
    rg_putw(2);
    put_num(rg_ncall);
    rg_putw(3);
    put_num(nf);
    rg_putw(4);
    if rg_nspc != 0 {
        rg_putw(5);
        put_num(rg_nspan);
        rg_putw(6);
        put_num(rg_nspc);
        rg_putw(7);
    }
    rg_putw(8);
    return 0;
}

// ---- typed spans ----
//
// @span(p, n) before a fn: parameter p has at least n bytes mapped, n a
// parameter, number or const (several pairs: @span(p, n, q, 32)). A checker
// fact only, like @pre: codegen is unchanged. In the body p gets form
// RG_SPAN (length the local n) or RG_AVAIL (a constant length); neither may
// be assigned (60). Every direct call proves the span from the argument's
// form (rg_span_call), or the call is an unproven site. Unlike inferred
// requirements, a span is declared, so it holds on call cycles too.

// The k-th (from 0) parameter symbol of function i, or SF_NONE.
@total fn rg_pnth(i: u64, k: u64) -> u64 {
    if i >= MAX_FN {
        fail_at(1, 0);
    }
    let t = fl_tok[i];
    if t >= MAX_TOK {
        fail_at(1, 0);
    }
    t = t + 1;
    let n = 0;
    let d = 0;
    while t < MAX_TOK && tok_kind[t] != TK_EOF fuel MAX_TOK {
        if sf_isp(t, P_RP) && d == 0 {
            return SF_NONE;
        }
        if sf_isp(t, P_LP) || sf_isp(t, P_LS) {
            if d >= MAX_TOK {
                fail_at(1, 0);
            }
            d = d + 1;
        } else if sf_isp(t, P_RP) || sf_isp(t, P_RS) {
            if d == 0 {
                fail_at(1, 0);
            }
            d = d - 1;
        } else if d == 0 && tok_kind[t] == TK_IDENT && sf_isp(t + 1, P_COLON) {
            if n == k {
                return tok_val[t];
            }
            if n >= MAX_TOK {
                fail_at(1, 0);
            }
            n = n + 1;
        }
        t = t + 1;
    }
    return SF_NONE;
}

// The index of function i's parameter s, or SF_NONE.
@total fn rg_pof(i: u64, s: u64) -> u64 {
    let k = 0;
    while k < RG_PLIST fuel RG_PLIST {
        let p = rg_pnth(i, k);
        if p == SF_NONE {
            return SF_NONE;
        }
        if p == s {
            return k;
        }
        k = k + 1;
    }
    return SF_NONE;
}

// A span length at token t: a number, a const or a parameter, alone or
// scaled as "len * K" (K a number or const from 1 to 2^16: @span(p, n * 8)
// says p has 8n bytes, for word accessors indexed in words). 1 with the
// constant bytes in rg_sc, 2 with the parameter's index in rg_sc and its
// scale in rg_ss (1 unscaled), 0 malformed. rg_sw: the length's tokens (1
// or 3), so the next pair starts at t + rg_sw + 1.
const RG_SMAX = 65536;
var rg_sc: u64;
var rg_ss: u64;
var rg_sw: u64;
@total fn rg_slen(i: u64, t: u64) -> u64 {
    if t >= MAX_TOK {
        fail_at(1, 0);
    }
    rg_ss = 1;
    rg_sw = 1;
    let k = 1;
    if t + 2 < MAX_TOK && sf_isp(t + 1, P_STAR) {
        rg_sw = 3;
        k = 0;
        let kt = t + 2;
        if tok_kind[kt] == TK_NUM {
            k = tok_val[kt];
        } else if tok_kind[kt] == TK_IDENT {
            let kv = tok_val[kt];
            if kv >= SYM_CAP {
                fail_at(1, 0);
            }
            if cn_def[kv] {
                k = cn_val[kv];
            }
        }
        if k == 0 || k > RG_SMAX {
            return 0;
        }
    }
    if tok_kind[t] == TK_NUM {
        let x = tok_val[t];
        if k == 1 {
            // Unscaled: any number (one past 2^47 is a span no caller
            // can prove, a function every call of which is unproven).
            rg_sc = x;
            return 1;
        }
        if x > SF_ADDR_TOP {
            return 0;
        }
        let xk = x * k;
        if xk > SF_ADDR_TOP {
            return 0;
        }
        rg_sc = xk;
        return 1;
    }
    if tok_kind[t] == TK_IDENT {
        let v = tok_val[t];
        if v >= SYM_CAP {
            fail_at(1, 0);
        }
        if cn_def[v] {
            let c = cn_val[v];
            if k == 1 {
                rg_sc = c;
                return 1;
            }
            if c > SF_ADDR_TOP {
                return 0;
            }
            let ck = c * k;
            if ck > SF_ADDR_TOP {
                return 0;
            }
            rg_sc = ck;
            return 1;
        }
    }
    if tok_kind[t] == TK_IDENT {
        rg_sc = rg_pof(i, tok_val[t]);
        if rg_sc != SF_NONE {
            rg_ss = k;
            return 2;
        }
    }
    return 0;
}

// After function i's (name s) parameters: its spans' forms.
@total fn rg_spans(i: u64, s: u64, line: u64) -> u64 {
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    let t = rg_spn[s];
    if t == 0 {
        return 0;
    }
    let e = sf_match(t - 1);
    // A pair is 4 or 6 tokens: count pairs for the loop's bound.
    let c = 0;
    while c < MAX_TOK && t < e fuel MAX_TOK {
        if t < MAX_TOK - 4 && sf_iskw(t, S_RETURN) {
            // @span(return, n): every return proves its value has n bytes
            // (rg_return); a @trusted function's is trusted.
            let lk = rg_slen(i, t + 2);
            let w = rg_sw;
            if !sf_isp(t + 1, P_COMMA) || lk == 0 || !(sf_isp(t + 2 + w, P_COMMA) || t + 2 + w == e) || rg_crk != 0 {
                sf_viol(60, line);
                return 0;
            }
            rg_crk = lk;
            rg_crv = rg_sc;
            rg_crs = rg_ss;
            if lk == 2 {
                rg_crv = tok_val[t + 2];
                if rg_crv >= SYM_CAP {
                    fail_at(1, 0);
                }
                if rg_cnt[rg_crv] != 0 {
                    sf_viol(60, line);
                    return 0;
                }
            }
            if (sf_attr[s] & SF_A_TRUSTED) != 0 {
                rg_crk = 0;
            }
        } else {
            let p = tok_val[t];
            let pk = SF_NONE;
            if tok_kind[t] == TK_IDENT {
                pk = rg_pof(i, p);
            }
            if pk == SF_NONE || sf_isp(t + 1, P_COMMA) == 0 {
                sf_viol(60, line);
                return 0;
            }
            if p >= SYM_CAP {
                fail_at(1, 0);
            }
            if rg_cnt[p] != 0 {
                sf_viol(60, line);
                return 0;
            }
            if t >= MAX_TOK - 2 {
                fail_at(1, 0);
            }
            let lk = rg_slen(i, t + 2);
            let ss = rg_ss;
            if lk == 0 || !(sf_isp(t + 2 + rg_sw, P_COMMA) || t + 2 + rg_sw == e) {
                sf_viol(60, line);
                return 0;
            }
            if p >= SYM_CAP {
                fail_at(1, 0);
            }
            rg_fep[p] = rg_ep;
            rg_fv[p] = 0;
            rg_fl[p] = 0;
            if lk == 1 {
                rg_fk[p] = RG_AVAIL;
                rg_fv[p] = rg_sc;
            } else {
                let n = tok_val[t + 2];
                if n >= SYM_CAP {
                    fail_at(1, 0);
                }
                if rg_cnt[n] != 0 {
                    sf_viol(60, line);
                    return 0;
                }
                if p >= SYM_CAP || ss == 0 || ss > RG_SMAX {
                    fail_at(1, 0);
                }
                rg_fk[p] = RG_SPAN;
                rg_fr[p] = rg_senc(n, ss);
                // K * n bytes mapped below 2^47: n is at most 2^47 / K.
                sf_constrain(n, P_LE, 0, SF_ADDR_TOP / ss);
            }
        }
        let st = 4;
        if rg_sw == 3 {
            st = 6;
        }
        t = t + st;
        c = c + 1;
    }
    return 0;
}

// After function i's (name s) parameters: its @span0(p, K, ...) pairs.
// Parameter p is 0 or the base of K mapped bytes (an optional buffer):
// p has no form, so no site rests on it and no requirement is inferred
// from it, and where the interval prover knows p nonzero (a guard p != 0,
// or p == 0 failing) its value has K bytes (rg_name). K is a constant
// expression of one token, or "N * K"; p is a parameter the body never
// assigns (a moved one, a second pair for p or a @span of p is 60).
@total fn rg_spans0(i: u64, s: u64, line: u64) -> u64 {
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    let t = rg_sp0[s];
    if t == 0 {
        return 0;
    }
    let e = sf_match(t - 1);
    let c = 0;
    while c < MAX_TOK && t < e fuel MAX_TOK {
        if t >= MAX_TOK - 8 {
            fail_at(1, 0);
        }
        let p = tok_val[t];
        let pk = SF_NONE;
        if tok_kind[t] == TK_IDENT {
            pk = rg_pof(i, p);
        }
        if pk == SF_NONE || sf_isp(t + 1, P_COMMA) == 0 {
            sf_viol(60, line);
            return 0;
        }
        if p >= SYM_CAP {
            fail_at(1, 0);
        }
        let lk = rg_slen(i, t + 2);
        let sw = rg_sw;
        if lk != 1 || rg_sc == 0 || rg_sc > SF_ADDR_TOP || !(sf_isp(t + 2 + sw, P_COMMA) || t + 2 + sw == e) {
            sf_viol(60, line);
            return 0;
        }
        if rg_sep[p] != rg_ep || rg_cnt[p] != 0 || rg_z0ep[p] == rg_ep || (rg_fep[p] == rg_ep && rg_fk[p] != RG_PARAM) {
            sf_viol(60, line);
            return 0;
        }
        rg_z0ep[p] = rg_ep;
        rg_z0k[p] = rg_sc;
        rg_fep[p] = 0;
        t = t + sw + 3;
        c = c + 1;
    }
    return 0;
}

// Whether the argument at stack index a is 0 or the base of q mapped
// bytes: known 0 (its interval is [0, 0]), q bytes by its form, or the
// caller's own stable @span0 parameter of at least q bytes passed on
// whole (it is 0 or those bytes on every call, rg_span0_call).
fn rg_span0_ok(a: u64, q: u64) -> u64 {
    if a >= SF_ARGS {
        fail_at(1, 0);
    }
    if sf_ash[a] == 0 {
        return 1;
    }
    let ta = rg_at[a];
    if ta < MAX_TOK - 1 && tok_kind[ta] == TK_IDENT && (sf_isp(ta + 1, P_COMMA) || sf_isp(ta + 1, P_RP)) {
        let x = tok_val[ta];
        if x < SYM_CAP && rg_z0ep[x] == rg_ep && rg_ep != 0 && rg_stable(x) && rg_z0k[x] >= q {
            return 1;
        }
    }
    if q > SF_ADDR_TOP {
        return 0;
    }
    return rg_has(rg_ak[a], rg_av[a], rg_ar[a], q);
}

// A call of function j: each @span0 its declaration names (a site of
// kind 19, as a @span argument).
fn rg_span0_call(j: u64, base: u64, na: u64, line: u64) -> u64 {
    if j >= MAX_FN {
        fail_at(1, 0);
    }
    let y = fl_sym[j];
    if y >= SYM_CAP {
        fail_at(1, 0);
    }
    let t = rg_sp0[y];
    if t == 0 {
        return 0;
    }
    let e = sf_match(t - 1);
    let g = 0;
    while g < MAX_TOK && t < MAX_TOK - 8 && t + 2 < e fuel MAX_TOK {
        g = g + 1;
        let pk = rg_pof(j, tok_val[t]);
        let lk = rg_slen(j, t + 2);
        let sc = rg_sc;
        let sw = rg_sw;
        let ok = 0;
        if pk != SF_NONE && pk < na && lk == 1 {
            if base >= SF_ARGS || pk >= SF_ARGS - base {
                fail_at(1, 0);
            }
            ok = rg_span0_ok(base + pk, sc);
        }
        if sf_quiet == 0 && sf_infer == 0 {
            let ic3 = rg_ncall;
            let ns = rg_nspc;
            let nk = rg_nspan;
            if ic3 >= T0_U64_MAX || ns >= T0_U64_MAX || nk >= T0_U64_MAX {
                fail_at(1, 0);
            }
            rg_ncall = ic3 + 1;
            rg_nspc = ns + 1;
            if ok {
                rg_nspan = nk + 1;
            }
        }
        sf_pv_ur(j, ok);
        sf_pv_us(j, ok);
        sf_sitek(ok, line, 19);
        t = t + sw + 3;
    }
    return 0;
}

// Whether the argument at stack index a has as many bytes mapped as the
// argument at b says (b SF_NONE: q bytes).
fn rg_span_ok(a: u64, b: u64, q0: u64) -> u64 {
    let q = q0;
    let bs = SF_NONE;
    if b != SF_NONE {
        if b >= SF_ARGS {
            fail_at(1, 0);
        }
        q = sf_ash[b];
        bs = sf_ass[b];
    }
    if a >= SF_ARGS {
        fail_at(1, 0);
    }
    let k = rg_ak[a];
    if k == RG_SPAN && rg_av[a] == 0 && bs != SF_NONE {
        // The same length, or a local known at most it (a scaled span
        // has at least as many bytes).
        let m = rg_sn(rg_ar[a]);
        if bs == m || (bs < SYM_CAP && sf_loc[bs] != 0 && sf_rel(bs, m)) {
            return 1;
        }
    }
    if q > SF_ADDR_TOP {
        return 0;
    }
    return rg_has(k, rg_av[a], rg_ar[a], q);
}

// Function j's @span(return, n) when its callers may rely on it (j is
// checked, so its body proved it, or @trusted): 1 with the constant in
// rg_sc, 2 with the parameter's index in rg_sc, else 0.
fn rg_rspan(j: u64) -> u64 {
    if j >= MAX_FN {
        fail_at(1, 0);
    }
    let fs = fl_sym[j];
    if fs >= SYM_CAP {
        fail_at(1, 0);
    }
    if (sf_attr[fs] & (SF_A_TOTAL | SF_A_TRUSTED)) == 0 {
        return 0;
    }
    let t = rg_spn[fs];
    if t == 0 {
        return 0;
    }
    let e = sf_match(t - 1);
    let g = 0;
    while g < MAX_TOK && t + 2 < e fuel MAX_TOK {
        g = g + 1;
        if sf_iskw(t, S_RETURN) {
            return rg_slen(j, t + 2);
        }
        rg_slen(j, t + 2);
        let st = 4;
        if rg_sw == 3 {
            st = 6;
        }
        t = t + st;
    }
    return 0;
}

// After a call of function j (arguments at base, na of them), with rg_x*
// its result's form: the callee's @span(return, n). A stable local length
// makes the result a span of that length; otherwise the length's lower
// bound is the bytes it has. The declared span is all the caller gets,
// even where the callee's returns point into a larger region.
fn rg_rcall(j: u64, base: u64, na: u64) -> u64 {
    let k = rg_rspan(j);
    if k != 0 {
        rg_none();
    }
    if k == 1 && rg_sc <= SF_ADDR_TOP {
        rg_xk = RG_AVAIL;
        rg_xv = rg_sc;
    }
    if k == 2 && rg_sc < na {
        if base >= SF_ARGS || rg_sc >= SF_ARGS - base {
            fail_at(1, 0);
        }
        let a = base + rg_sc;
        if a >= SF_ARGS {
            fail_at(1, 0);
        }
        let s = sf_ass[a];
        let lo = sf_asl[a];
        // A scaled length (@span(return, n * K)) keeps its scale.
        let ks = rg_ss;
        if ks == 0 || ks > RG_SMAX {
            fail_at(1, 0);
        }
        if rg_stable(s) {
            rg_xk = RG_SPAN;
            rg_xr = rg_senc(s, ks);
        } else if lo > 0 && lo <= SF_ADDR_TOP / ks {
            rg_xk = RG_AVAIL;
            rg_xv = lo * ks;
        }
    }
    return 0;
}

// A sub-span argument pair "x + y" (at a) and "m - y" (at b): the bytes
// [x + y, x + m) are mapped when x has m bytes, since the calling code
// computed m - y without a trap (y <= m). y is a local, a constant or a
// number, so both arguments read one value of it (a global could change
// in a call between them).
fn rg_subspan_ok(a: u64, b: u64) -> u64 {
    if a >= SF_ARGS || b >= SF_ARGS {
        fail_at(1, 0);
    }
    let ta = rg_at[a];
    let tb = rg_at[b];
    if ta >= MAX_TOK - 4 || tb >= MAX_TOK - 4 {
        return 0;
    }
    if tok_kind[ta] != TK_IDENT || !sf_isp(ta + 1, P_PLUS) || !sf_isp(tb + 1, P_MINUS) {
        return 0;
    }
    if !(sf_isp(ta + 3, P_COMMA) || sf_isp(ta + 3, P_RP)) || !(sf_isp(tb + 3, P_COMMA) || sf_isp(tb + 3, P_RP)) {
        return 0;
    }
    let y = ta + 2;
    if tok_kind[y] != tok_kind[tb + 2] || tok_val[y] != tok_val[tb + 2] {
        return 0;
    }
    let yv = tok_val[y];
    if tok_kind[y] == TK_IDENT {
        if yv >= SYM_CAP {
            fail_at(1, 0);
        }
        if !rg_local(yv) && cn_def[yv] == 0 {
            return 0;
        }
    } else if tok_kind[y] != TK_NUM {
        return 0;
    }
    rg_name(tok_val[ta]);
    let k = rg_xk;
    let v = rg_xv;
    let r = rg_xr;
    rg_none();
    let m = tok_val[tb];
    if tok_kind[tb] == TK_NUM {
        return m <= SF_ADDR_TOP && rg_has(k, v, r, m);
    }
    if tok_kind[tb] != TK_IDENT {
        return 0;
    }
    if m >= SYM_CAP {
        fail_at(1, 0);
    }
    if cn_def[m] {
        return cn_val[m] <= SF_ADDR_TOP && rg_has(k, v, r, cn_val[m]);
    }
    if !rg_local(m) {
        return 0;
    }
    if k == RG_SPAN && v == 0 && (m == rg_sn(r) || sf_rel(m, rg_sn(r))) {
        return 1;
    }
    let h = sf_vhi[m];
    return h <= SF_ADDR_TOP && rg_has(k, v, r, h);
}

// A fit-guard sub-span argument pair "x + y" (at a) and "n" (at b): the
// bytes [x + y, x + y + n) are mapped when x has m bytes and y + n <= m is
// known (safety.tl sf_bnd: a guard "n > m - y" failed, its m - y computed
// without a trap, so neither the sum nor the difference wrapped). y and n
// are locals, so both arguments read the values the guard compared.
fn rg_fitspan_ok(a: u64, b: u64) -> u64 {
    if a >= SF_ARGS || b >= SF_ARGS {
        fail_at(1, 0);
    }
    let ta = rg_at[a];
    let tb = rg_at[b];
    if ta >= MAX_TOK - 4 || tb >= MAX_TOK - 4 {
        return 0;
    }
    if tok_kind[ta] != TK_IDENT || !sf_isp(ta + 1, P_PLUS) || tok_kind[ta + 2] != TK_IDENT || tok_kind[tb] != TK_IDENT {
        return 0;
    }
    if !(sf_isp(ta + 3, P_COMMA) || sf_isp(ta + 3, P_RP)) || !(sf_isp(tb + 1, P_COMMA) || sf_isp(tb + 1, P_RP)) {
        return 0;
    }
    let y = tok_val[ta + 2];
    let n = tok_val[tb];
    if y >= SYM_CAP || n >= SYM_CAP {
        fail_at(1, 0);
    }
    if !rg_local(y) || !rg_local(n) {
        return 0;
    }
    rg_name(tok_val[ta]);
    let k = rg_xk;
    let v = rg_xv;
    let r = rg_xr;
    rg_none();
    if k == RG_SPAN && v == 0 {
        // x's own span length m, or a local known at most it.
        let sn = rg_sn(r);
        if sf_bnd(y, n, sn) {
            return 1;
        }
    }
    // Any local m with y + n <= m whose upper bound x's region covers.
    let i = 0;
    while i < sf_nrl fuel SF_REL {
        let m = sf_rls[i];
        let rb = sf_rlb[i];
        if rb >= SF_FIT_BND && m < SYM_CAP && sf_bnd(y, n, m) {
            if k == RG_SPAN && v == 0 && sf_rel(m, rg_sn(r)) {
                return 1;
            }
            let h = sf_vhi[m];
            if h <= SF_ADDR_TOP && rg_has(k, v, r, h) {
                return 1;
            }
        }
        i = i + 1;
    }
    return 0;
}

// A scaled span argument: the argument at a has k times as many bytes
// mapped as the argument at b says (@span(p, n * k)). Either the base of a
// span of m * K bytes (a scaled span parameter, or a getter's
// @span(return, m * K) result) passed with n the same m (or a local known
// at most it) and K at least k, or b's upper bound times k.
fn rg_span_scaled(a: u64, b: u64, k: u64) -> u64 {
    if a >= SF_ARGS || b >= SF_ARGS || k == 0 || k > RG_SMAX {
        fail_at(1, 0);
    }
    let bs = sf_ass[b];
    if bs != SF_NONE && rg_ak[a] == RG_SPAN && rg_av[a] == 0 && rg_sk(rg_ar[a]) >= k {
        let m = rg_sn(rg_ar[a]);
        if bs == m || (bs < SYM_CAP && sf_loc[bs] != 0 && sf_rel(bs, m)) {
            return 1;
        }
    }
    let q = sf_ash[b];
    if q > SF_ADDR_TOP {
        return 0;
    }
    let qk = q * k;
    return qk <= SF_ADDR_TOP && rg_has(rg_ak[a], rg_av[a], rg_ar[a], qk);
}

// A call of function j: each @span its declaration names.
fn rg_span_call(j: u64, base: u64, na: u64, line: u64) -> u64 {
    if j >= MAX_FN {
        fail_at(1, 0);
    }
    let y = fl_sym[j];
    if y >= SYM_CAP {
        fail_at(1, 0);
    }
    let t = rg_spn[y];
    if t == 0 {
        return 0;
    }
    let e = sf_match(t - 1);
    let g = 0;
    while g < MAX_TOK && t < MAX_TOK && t + 2 < e fuel MAX_TOK {
        g = g + 1;
        if sf_iskw(t, S_RETURN) {
            // The result's span: the callee proves it (rg_rcall).
            rg_slen(j, t + 2);
            let st = 4;
            if rg_sw == 3 {
                st = 6;
            }
            t = t + st;
            continue;
        }
        let pk = rg_pof(j, tok_val[t]);
        let lk = rg_slen(j, t + 2);
        let sc = rg_sc;
        let ss = rg_ss;
        let sw = rg_sw;
        let ok = 0;
        if pk != SF_NONE && pk < na {
            // rg_span_ok fails past SF_ARGS too.
            if lk == 1 {
                if base >= SF_ARGS || pk >= SF_ARGS {
                    fail_at(1, 0);
                }
                ok = rg_span_ok(base + pk, SF_NONE, sc);
            } else if lk == 2 && sc < na && ss == 1 {
                if base >= SF_ARGS || pk >= SF_ARGS || sc >= SF_ARGS {
                    fail_at(1, 0);
                }
                ok = rg_span_ok(base + pk, base + sc, 0);
                if ok == 0 {
                    ok = rg_subspan_ok(base + pk, base + sc);
                }
                if ok == 0 {
                    ok = rg_fitspan_ok(base + pk, base + sc);
                }
            } else if lk == 2 && sc < na {
                if base >= SF_ARGS || pk >= SF_ARGS || sc >= SF_ARGS {
                    fail_at(1, 0);
                }
                ok = rg_span_scaled(base + pk, base + sc, ss);
            }
        }
        if sf_quiet == 0 && sf_infer == 0 {
            let ic3 = rg_ncall;
            if ic3 >= T0_U64_MAX {
                fail_at(1, 0);
            }
            rg_ncall = ic3 + 1;
            let ns = rg_nspc;
            let nk = rg_nspan;
            if ns >= T0_U64_MAX || nk >= T0_U64_MAX {
                fail_at(1, 0);
            }
            rg_nspc = ns + 1;
            if ok {
                rg_nspan = nk + 1;
            }
        }
        sf_pv_ur(j, ok);
        sf_pv_us(j, ok);
        // n * K below 2^47 by n's interval, or only by region facts
        // (sf_pvsl: then a caller in sf_pvtr leaves it unproven)
        if ok && sf_quiet == 0 && sf_infer == 0 && lk == 2 && sc < na && ss >= 1 && sf_pvat < MAX_TOK {
            if base >= SF_ARGS || sc >= SF_ARGS {
                fail_at(1, 0);
            }
            let xl = base + sc;
            if xl >= SF_ARGS {
                fail_at(1, 0);
            }
            if sf_ash[xl] > SF_ADDR_TOP / ss {
                sf_pvsl[sf_pvat] = 1;
            }
        }
        sf_sitek(ok, line, 19);
        let st = 4;
        if sw == 3 {
            st = 6;
        }
        t = t + st;
    }
    return 0;
}

// The atom "x + K op y" (or "y op x + K"), tokens s..s+5, holding (pos) or
// not: the fact x + d <= y it gives.
@total fn rg_atom5(s: u64, pos: u64) -> u64 {
    let x = SF_NONE;
    let y = SF_NONE;
    let kk = 0;
    let op = 0;
    if s >= MAX_TOK - 1 {
        fail_at(1, 0);
    }
    if un_tk(s + 1) == TK_P && un_tv(s + 1) == P_PLUS && un_tk(s + 3) == TK_P && sf_cmp_op(un_tv(s + 3)) {
        // x + K op y
        x = s;
        kk = s + 2;
        if s >= MAX_TOK - 3 {
            fail_at(1, 0);
        }
        op = un_tv(s + 3);
        y = s + 4;
    } else if un_tk(s + 1) == TK_P && sf_cmp_op(un_tv(s + 1)) && un_tk(s + 3) == TK_P && un_tv(s + 3) == P_PLUS {
        // y op x + K, as x + K op' y
        y = s;
        if s >= MAX_TOK - 1 {
            fail_at(1, 0);
        }
        op = sf_flip(un_tv(s + 1));
        x = s + 2;
        kk = s + 4;
    } else if un_tk(s + 1) == TK_P && un_tv(s + 1) == P_MINUS && un_tk(s + 3) == TK_P && sf_cmp_op(un_tv(s + 3)) {
        // y - x op K (the - is checked, so y >= x), as x + K op' y
        y = s;
        x = s + 2;
        if s >= MAX_TOK - 3 {
            fail_at(1, 0);
        }
        op = sf_flip(un_tv(s + 3));
        kk = s + 4;
    } else {
        return 0;
    }
    if pos == 0 {
        op = sf_negate(op);
    }
    if un_tk(x) != TK_IDENT || un_tk(y) != TK_IDENT {
        return 0;
    }
    // Identifiers' values are symbols.
    let vx = un_tv(x);
    let vy = un_tv(y);
    if vx >= SYM_CAP || vy >= SYM_CAP {
        fail_at(1, 0);
    }
    if sf_loc[vx] == 0 || sf_loc[vy] == 0 {
        return 0;
    }
    let k = 0;
    let vk = un_tv(kk);
    if un_tk(kk) == TK_NUM {
        k = vk;
    } else if un_tk(kk) == TK_IDENT && vk < SYM_CAP && cn_def[vk] {
        k = cn_val[vk];
    } else {
        return 0;
    }
    if k > RG_SMAX {
        return 0;
    }
    // The sum is computed without wrapping (its + site is checked), so
    // x + K < y gives x + K + 1 <= y.
    let d = k;
    if op == P_LT {
        d = k + 1;
    } else if op != P_LE && op != P_EQEQ {
        return 0;
    }
    sf_rel_d(vx, vy, d);
    let yhi = sf_vhi[vy];
    if yhi >= d {
        sf_constrain(vx, P_LE, 0, yhi - d);
    }
    return 0;
}


// ---- span-carrying globals ----
// A scalar u64 global g whose every assignment in the program is "g = A;",
// A one of mmap(K) or arena_alloc(K) (K a literal or a constant), a call
// of a function whose @span(return, ...) gives K bytes for its arguments
// (a constant length, or a length parameter passed a literal or constant
// times its scale), 0, or another such global of the same K; that has no
// nonzero initializer, no local, parameter or field of its name, and is
// never an argument of mprotect, call2 or a syscall6 whose number is not
// a literal or constant other than mmap, mprotect, munmap, mremap and
// madvise (9, 10, 11, 25, 28): g is 0 or the base of K mapped bytes, and
// nothing unmaps them (mmap and arena_alloc trap rather than return an
// error). Where the interval prover knows g >= 1 (a guard
// "if g == 0 { return ...; }"), g's value has K bytes (rg_name).
var rg_gsp: [u64; SYM_CAP];
// Per symbol: 1 not a candidate (a local, parameter or field of its name,
// a nonzero initializer, an unmapping syscall's argument, another
// assignment), 0 still a candidate.
var rg_gbad: [u8; SYM_CAP];
// Per symbol: a local, parameter or field of the name somewhere, so a
// constant of the name is not read as one.
var rg_gshd: [u8; SYM_CAP];
// Per symbol: c + 1 when the global's span is K * c bytes for c a
// runtime-sized cap global (rg_gcap_ok), else 0 (a constant K).
var rg_gcs: [u64; SYM_CAP];
// rg_garg's cap: c + 1 for an argument "c", "K * c" or "c * K", else 0.
var rg_gcap: u64;
// Per symbol: 1 when it is some span global's cap (rg_gcs).
var rg_giscap: [u8; SYM_CAP];
var rg_gval: u64;
// Declared span globals ("@span(K) var g: u64;"): per symbol, the token
// after the attribute's "(" (rg_vsp, sf_attr_var), and 1 once
// rg_gspans folded K (rg_gdec). g's every store, in every function, must
// prove its value has K bytes or is 0 (rg_gstore, 65); where the prover
// knows g nonzero its value has K bytes, as an allocated span global's.
var rg_vsp: [u64; SYM_CAP];
var rg_gdec: [u8; SYM_CAP];

@total fn rg_gcand(s: u64) -> u64 {
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    if gv_def[s] == 0 || cn_def[s] != 0 {
        return 0;
    }
    let ty = gv_ty[s];
    if ty >= MAX_TY {
        fail_at(1, 0);
    }
    return ty_kind[ty] == TYK_U64;
}

// The literal or unshadowed constant at token t, in rg_gval.
@total fn rg_gnum(t: u64) -> u64 {
    if sf_tk(t) == TK_NUM {
        rg_gval = sf_tv(t);
        return 1;
    }
    if sf_tk(t) != TK_IDENT {
        return 0;
    }
    let s = sf_ts(t);
    if cn_def[s] == 0 || rg_gshd[s] != 0 {
        return 0;
    }
    rg_gval = cn_val[s];
    return 1;
}

// The span "g = A;" gives g, A at tokens a.. ending at its ';': K >= 1
// for an allocation, 0 for the literal 0, SF_NONE for anything else, and
// for another global h, SF_NONE - 1 - h's symbol... returned through
// rg_gdep (h + 1, else 0).
var rg_gdep: u64;

// Argument want of the call whose "(" is token l: its first token, with
// the token after its last in rg_gae (SF_NONE when it has no such
// argument).
var rg_gae: u64;
fn rg_gargn(l: u64, want: u64) -> u64 {
    let e = sf_match(l);
    let t = l + 1;
    let s = t;
    let ix = 0;
    let kq = 0;
    while kq < MAX_TOK && t < e fuel MAX_TOK {
        kq = kq + 1;
        if sf_isp(t, P_LP) || sf_isp(t, P_LS) {
            t = sf_match(t) + 1;
        } else if sf_isp(t, P_COMMA) {
            if ix == want {
                rg_gae = t;
                return s;
            }
            if ix >= T0_U64_MAX || t >= T0_U64_MAX {
                fail_at(1, 0);
            }
            ix = ix + 1;
            t = t + 1;
            s = t;
        } else {
            t = t + 1;
        }
    }
    if ix == want && s < e {
        rg_gae = e;
        return s;
    }
    rg_gae = SF_NONE;
    return SF_NONE;
}

// Whether s names a global that can be a span's cap: a u64 var, not a
// constant, with no local, parameter or field of its name.
@total fn rg_gcapc(s: u64) -> u64 {
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    return rg_gcand(s) && rg_gshd[s] == 0;
}

// A parenthesized constant sum of products at token x (before u): the
// token after its ")" with its value in rg_gval, else 0. No nesting: the
// inside is literals and unshadowed constants joined by * and +.
fn rg_gparen(x: u64, u: u64) -> u64 {
    if x >= u || u > MAX_TOK || !sf_isp(x, P_LP) {
        return 0;
    }
    let e = sf_match(x);
    if e >= u || e <= x + 1 {
        return 0;
    }
    let sum = 0;
    let prod = 1;
    let want = 1;
    let y = x + 1;
    let k = 0;
    while y < e && k < 64 fuel 64 {
        k = k + 1;
        if want {
            if !rg_gnum(y) {
                return 0;
            }
            let v = rg_gval;
            if v == 0 {
                prod = 0;
            } else {
                if prod > SF_ADDR_TOP / v {
                    return 0;
                }
                prod = prod * v;
            }
            want = 0;
        } else if sf_isp(y, P_STAR) {
            want = 1;
        } else if sf_isp(y, P_PLUS) {
            if prod > SF_ADDR_TOP {
                return 0;
            }
            if sum > SF_ADDR_TOP - prod {
                return 0;
            }
            sum = sum + prod;
            prod = 1;
            want = 1;
        } else {
            return 0;
        }
        y = y + 1;
    }
    if want || y != e || prod > SF_ADDR_TOP || sum > SF_ADDR_TOP - prod {
        return 0;
    }
    rg_gval = sum + prod;
    return e + 1;
}

// An allocation's size argument, tokens [t, u): a constant expression
// (literals and unshadowed constants joined by * and +, products binding
// tighter, folded into rg_gval; rg_gcap 0), or a product of such factors
// with one cap global c among them, K * c in any order (rg_gval the
// constant factors' product K, rg_gcap c + 1). Any value past SF_ADDR_TOP,
// any other token, or a cap beside a + is no size (0).
fn rg_garg(t: u64, u: u64) -> u64 {
    rg_gcap = 0;
    if t >= u || u > MAX_TOK {
        return 0;
    }
    let sum = 0;
    let prod = 1;
    let cap = 0;
    let plus = 0;
    let want = 1;
    let x = t;
    let k = 0;
    while x < u && k < 64 fuel 64 {
        k = k + 1;
        if want {
            let pv = rg_gparen(x, u);
            if pv != 0 || rg_gnum(x) {
                let v = rg_gval;
                if pv != 0 {
                    // a parenthesized constant sum of products
                    x = pv - 1;
                }
                if v == 0 {
                    prod = 0;
                } else {
                    if prod > SF_ADDR_TOP / v {
                        return 0;
                    }
                    prod = prod * v;
                }
            } else if sf_tk(x) == TK_IDENT && rg_gcapc(sf_ts(x)) && cap == 0 {
                cap = sf_ts(x) + 1;
            } else {
                return 0;
            }
            want = 0;
        } else if sf_isp(x, P_STAR) {
            want = 1;
        } else if sf_isp(x, P_PLUS) {
            if prod > SF_ADDR_TOP {
                return 0;
            }
            if sum > SF_ADDR_TOP - prod {
                return 0;
            }
            sum = sum + prod;
            prod = 1;
            plus = 1;
            want = 1;
        } else {
            return 0;
        }
        x = x + 1;
    }
    if want || x != u || prod > SF_ADDR_TOP {
        return 0;
    }
    if (cap != 0 && plus != 0) || cap > SYM_CAP {
        return 0;
    }
    if sum > SF_ADDR_TOP - prod {
        return 0;
    }
    rg_gval = sum + prod;
    rg_gcap = cap;
    return 1;
}

fn rg_grhs(a: u64) -> u64 {
    rg_gdep = 0;
    rg_gcap = 0;
    if a >= MAX_TOK - 4 {
        return SF_NONE;
    }
    if sf_tk(a) == TK_NUM && sf_tv(a) == 0 && sf_isp(a + 1, P_SEMI) {
        return 0;
    }
    if sf_tk(a) != TK_IDENT {
        return SF_NONE;
    }
    let f = sf_ts(a);
    if sf_isp(a + 1, P_SEMI) {
        if rg_gcand(f) && rg_gshd[f] == 0 {
            rg_gdep = f + 1;
            return 0;
        }
        return SF_NONE;
    }
    if !sf_isp(a + 1, P_LP) {
        return SF_NONE;
    }
    let e = sf_match(a + 1);
    if e >= MAX_TOK - 1 || !sf_isp(e + 1, P_SEMI) {
        return SF_NONE;
    }
    let k = 0;
    let kc = 0;
    if f == S_MMAP || f == S_ARENA {
        if !rg_garg(a + 2, e) {
            return SF_NONE;
        }
        k = rg_gval;
        kc = rg_gcap;
    } else if sf_user(f) && sf_fi[f] != 0 {
        let j = sf_fn_of(f);
        let rk = rg_rspan(j);
        if rk == 1 {
            k = rg_sc;
        } else if rk == 2 {
            // Argument rg_sc: a literal or constant, or K times a cap
            // global (rg_garg).
            let sc = rg_ss;
            let t = rg_gargn(a + 1, rg_sc);
            if t == SF_NONE || !rg_garg(t, rg_gae) || sc == 0 || sc > RG_SMAX || rg_gval > SF_ADDR_TOP / sc {
                return SF_NONE;
            }
            let gv = rg_gval;
            if sc == 0 || gv > SF_ADDR_TOP / sc {
                return SF_NONE;
            }
            k = gv * sc;
            kc = rg_gcap;
        } else {
            return SF_NONE;
        }
    } else {
        return SF_NONE;
    }
    if k == 0 || k > SF_ADDR_TOP || (kc != 0 && k > RG_SMAX) {
        return SF_NONE;
    }
    rg_gcap = kc;
    return k;
}

// Whether the syscall6 at token t (its name) may unmap or remap memory.
fn rg_gsys_bad(t: u64) -> u64 {
    if t >= MAX_TOK - 2 {
        return 1;
    }
    if rg_gnum(t + 2) == 0 || !(sf_isp(t + 3, P_COMMA) || sf_isp(t + 3, P_RP)) {
        return 1;
    }
    let v = rg_gval;
    if v == 28 {
        // madvise(p, n, advice) with a literal advice that keeps the
        // range mapped in this process and any child (Linux: 0-8, 11-23;
        // not MADV_REMOVE 9, MADV_DONTFORK 10 or the poison ones). The
        // contents may change (MADV_DONTNEED zeroes), the bounds do not.
        let a = rg_gargn(t + 1, 3);
        if a != SF_NONE && rg_gae == a + 1 && rg_gnum(a) && rg_gval <= 23 && rg_gval != 9 && rg_gval != 10 {
            return 0;
        }
        return 1;
    }
    return v == 9 || v == 10 || v == 11 || v == 25;
}

// Once per program, after sf_graph and before the walks.
fn rg_gspans() -> u64 {
    let n = t0_n_tok;
    if n > MAX_TOK {
        fail_at(1, 0);
    }
    // Names of locals, parameters and fields.
    let t = 1;
    while t < n && t + 1 < n fuel MAX_TOK {
        if sf_tk(t) == TK_IDENT && !sf_isp(t - 1, P_DOT) {
            let s = sf_ts(t);
            if sf_iskw(t - 1, S_LET) || (sf_isp(t + 1, P_COLON) && !sf_iskw(t - 1, S_VAR)) {
                rg_gshd[s] = 1;
                rg_gbad[s] = 1;
            }
        }
        t = t + 1;
    }
    // Initializers and unmapping calls.
    t = 1;
    while t < n && t + 6 < n fuel MAX_TOK {
        if sf_iskw(t - 1, S_VAR) && sf_tk(t) == TK_IDENT && sf_isp(t + 3, P_EQ) {
            let s = sf_ts(t);
            if !(sf_tk(t + 4) == TK_NUM && sf_tv(t + 4) == 0 && sf_isp(t + 5, P_SEMI)) {
                rg_gbad[s] = 1;
            }
        }
        if sf_tk(t) == TK_IDENT && sf_isp(t + 1, P_LP) {
            let f = sf_ts(t);
            let bad = f == S_MPROTECT || f == S_CALL2 || f == S_BUFADDR;
            if f == S_SYSCALL6 && rg_gsys_bad(t) {
                bad = 1;
            }
            if bad {
                let e = sf_match(t + 1);
                let u = t + 2;
                while u < e fuel MAX_TOK {
                    if sf_tk(u) == TK_IDENT {
                        rg_gbad[sf_ts(u)] = 1;
                    }
                    u = u + 1;
                }
            }
        }
        t = t + 1;
    }
    // Declared spans: K a constant expression (rg_garg); a declared
    // global named by an unmapping call, with a nonzero initializer or
    // shadowed by a local, parameter or field is 65 at its declaration.
    let sd = 0;
    while sd < SYM_CAP fuel SYM_CAP {
        let vt = rg_vsp[sd];
        if vt != 0 {
            // vt: the first token inside the attribute's parentheses
            let a0 = vt;
            if a0 < 1 || a0 >= MAX_TOK {
                fail_at(1, 0);
            }
            let e0 = sf_match(a0 - 1);
            if !rg_gcand(sd) || !rg_garg(a0, e0) || rg_gcap != 0 || rg_gval == 0 {
                tp = a0;
                t0_fail(60);
            }
            if rg_gbad[sd] != 0 {
                sf_viol(65, tok_line[a0]);
            } else {
                rg_gsp[sd] = rg_gval;
                rg_gcs[sd] = 0;
                rg_gdec[sd] = 1;
            }
        }
        sd = sd + 1;
    }
    // Assignments, until no K changes: a global's K comes from its
    // allocations and the globals it is assigned from.
    let round = 0;
    let more = 1;
    while more && round < 64 fuel 64 {
        more = 0;
        round = round + 1;
        t = 1;
        while t < n && t + 2 < n fuel MAX_TOK {
            if sf_tk(t) == TK_IDENT && sf_isp(t + 1, P_EQ) && !sf_isp(t - 1, P_DOT) && !sf_iskw(t - 1, S_LET) {
                let s = sf_ts(t);
                if rg_gcand(s) && rg_gbad[s] == 0 && rg_gdec[s] == 0 {
                    let k = rg_grhs(t + 2);
                    let kc = rg_gcap;
                    if rg_gdep != 0 {
                        let h = rg_gdep - 1;
                        if h >= SYM_CAP {
                            fail_at(1, 0);
                        }
                        // A runtime-sized span is not copied (its cap's
                        // check is per global).
                        if rg_gbad[h] != 0 || rg_gcs[h] != 0 {
                            k = SF_NONE;
                        } else {
                            k = rg_gsp[h];
                        }
                    }
                    if k == SF_NONE {
                        rg_gbad[s] = 1;
                        rg_gsp[s] = 0;
                        rg_gcs[s] = 0;
                        more = 1;
                    } else if k != 0 {
                        if rg_gsp[s] == 0 {
                            rg_gsp[s] = k;
                            rg_gcs[s] = kc;
                            more = 1;
                        } else if rg_gsp[s] != k || rg_gcs[s] != kc {
                            rg_gbad[s] = 1;
                            rg_gsp[s] = 0;
                            rg_gcs[s] = 0;
                            more = 1;
                        }
                    }
                }
            }
            t = t + 1;
        }
    }
    // A global assigned from one with no K yet (a cycle with no
    // allocation, or one stopped by the round limit) has none.
    more = 1;
    round = 0;
    while more && round < 64 fuel 64 {
        more = 0;
        round = round + 1;
        t = 1;
        while t < n && t + 2 < n fuel MAX_TOK {
            if sf_tk(t) == TK_IDENT && sf_isp(t + 1, P_EQ) && !sf_isp(t - 1, P_DOT) && !sf_iskw(t - 1, S_LET) {
                let s = sf_ts(t);
                if rg_gcand(s) && rg_gbad[s] == 0 && rg_gdec[s] == 0 {
                    rg_grhs(t + 2);
                    if rg_gdep != 0 {
                        let h = rg_gdep - 1;
                        if h >= SYM_CAP {
                            fail_at(1, 0);
                        }
                        if rg_gbad[h] != 0 || rg_gsp[h] == 0 || rg_gsp[h] != rg_gsp[s] || rg_gcs[h] != 0 || rg_gcs[s] != 0 {
                            rg_gbad[s] = 1;
                            rg_gsp[s] = 0;
                            rg_gcs[s] = 0;
                            more = 1;
                        }
                    }
                }
            }
            t = t + 1;
        }
    }
    if more {
        // Did not settle: keep no global's span.
        let s = 0;
        while s < SYM_CAP fuel SYM_CAP {
            rg_gsp[s] = 0;
            rg_gcs[s] = 0;
            s = s + 1;
        }
    }
    // A runtime-sized span keeps its cap only where the cap is fixed
    // before the global can be nonzero (rg_gcap_ok).
    let g = 0;
    while g < SYM_CAP fuel SYM_CAP {
        let gc = rg_gcs[g];
        if gc != 0 && !rg_gcap_ok(g, gc - 1) {
            rg_gbad[g] = 1;
            rg_gsp[g] = 0;
            rg_gcs[g] = 0;
            gc = 0;
        }
        if gc != 0 {
            rg_giscap[gc - 1] = 1;
        }
        g = g + 1;
    }
    return 0;
}

// A store "s = <value>;" just walked (the value's first token a), its
// form in rg_x* and its interval in sf_rlo / sf_rhi: a declared span
// global's value has its K bytes (an arena block, a mapped region or a
// declared span of at least K), is 0, or is another span global of at
// least K bytes (itself 0 or its bytes), in every function (65), so the
// declaration holds for every read in the program.
fn rg_gstore(s: u64, line: u64, a: u64) -> u64 {
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    if rg_gdec[s] == 0 || sf_quiet || sf_infer {
        return 0;
    }
    if sf_rhi == 0 {
        return 0;
    }
    // "g = h;" with h a span global of at least K bytes (allocated or
    // declared): h is 0 or K' >= K bytes, and so is g after it.
    if a < MAX_TOK - 1 && sf_tk(a) == TK_IDENT && sf_isp(a + 1, P_SEMI) {
        let h = sf_ts(a);
        if h < SYM_CAP && !rg_local(h) && rg_gsp[h] >= rg_gsp[s] && rg_gcs[h] == 0 && rg_gsp[h] <= SF_ADDR_TOP {
            sf_pa_add(sf_cur, s, 3, h);
            return 0;
        }
    }
    let k = rg_gsp[s];
    if (rg_xk == RG_AVAIL || rg_xk == RG_SPAN) && k != 0 && k <= SF_ADDR_TOP && rg_has(rg_xk, rg_xv, rg_xr, k) {
        // the store's region rests on this function's facts (rule 5)
        sf_pa_add(sf_cur, s, 2, 0);
        return 0;
    }
    sf_viol(65, line);
    return 0;
}

// The function whose body holds token t, else SF_NONE.
fn rg_gfn(t: u64) -> u64 {
    let i = 0;
    while i < n_fl fuel SF_FN {
        if sf_bs[i] < t && t < sf_be[i] {
            return i;
        }
        i = i + 1;
    }
    return SF_NONE;
}

// Global g is 0 or K * c mapped bytes with c's value at the read: c's
// initializer is absent or 0, no bufaddr takes its address, and c has
// one assignment in the program, a
// top-level statement of an @once region (which runs at most once) before
// g's only nonzero assignment in the same region, so c never changes once
// g is nonzero. 0 drops g's span.
fn rg_gcap_ok(g: u64, c: u64) -> u64 {
    if g >= SYM_CAP || c >= SYM_CAP {
        fail_at(1, 0);
    }
    let n = t0_n_tok;
    if n > MAX_TOK {
        fail_at(1, 0);
    }
    let tc = SF_NONE;
    let tg = SF_NONE;
    let t = 1;
    while t < n && t + 6 < n fuel MAX_TOK {
        if sf_tk(t) == TK_IDENT && !sf_isp(t - 1, P_DOT) {
            let s = sf_ts(t);
            if s == c && t >= 2 && sf_isp(t - 1, P_LP) && sf_tk(t - 2) == TK_IDENT && sf_ts(t - 2) == S_BUFADDR {
                // Its address could reach a store.
                return 0;
            }
            if s == c && sf_iskw(t - 1, S_VAR) && sf_isp(t + 3, P_EQ) && !(sf_tk(t + 4) == TK_NUM && sf_tv(t + 4) == 0 && sf_isp(t + 5, P_SEMI)) {
                return 0;
            }
            if sf_isp(t + 1, P_EQ) && !sf_iskw(t - 1, S_LET) && !sf_iskw(t - 1, S_VAR) {
                if s == c {
                    if tc != SF_NONE {
                        return 0;
                    }
                    tc = t;
                } else if s == g && !(sf_tk(t + 2) == TK_NUM && sf_tv(t + 2) == 0 && sf_isp(t + 3, P_SEMI)) {
                    if tg != SF_NONE {
                        return 0;
                    }
                    tg = t;
                }
            }
        }
        t = t + 1;
    }
    if tc == SF_NONE || tg == SF_NONE || tc >= tg {
        return 0;
    }
    let i = rg_gfn(tc);
    if i == SF_NONE || i >= SF_FN || rg_gfn(tg) != i || sf_once[sf_fs(i)] == 0 {
        return 0;
    }
    let rs = sf_ors[i];
    if rs == 0 || tc < rs || tg >= sf_ore[i] {
        return 0;
    }
    if !(tc == rs || sf_isp(tc - 1, P_SEMI) || sf_isp(tc - 1, P_RB)) {
        return 0;
    }
    // Depth 0 in the region: not inside a loop or a branch's block.
    if tc >= MAX_TOK {
        return 0;
    }
    let d = 0;
    t = rs;
    while t < tc fuel MAX_TOK {
        if sf_isp(t, P_LB) {
            if d >= T0_U64_MAX {
                fail_at(1, 0);
            }
            d = d + 1;
        } else if sf_isp(t, P_RB) {
            if d == 0 {
                return 0;
            }
            d = d - 1;
        }
        t = t + 1;
    }
    return d == 0;
}
@halts("the compiler: a bad program or a full table stops it with its error code");

// ---- C-string parameters (docs/ARCHITECTURE.md, "C-string parameters") ----
// @cstr(p, K) on a function: p points at bytes p[0..z] that are mapped,
// p[z] == 0 with z < K, and that nothing writes while the function runs.
// Every call proves it (rg_cs_call): the argument is the caller's own
// @cstr parameter with a K no larger, or exactly the name of a global
// [u8; S] array whose bytes hold a 0 at an index z < K (its string
// initializer is shorter than S or holds a 0; no initializer is all 0)
// and whose name appears nowhere else in the program except as such an
// argument or inside the source argument of mem_copy (rg_cs_scan), so no
// store can reach it. In the body p has form RG_CSTR; p + i, i a cursor of
// p (i <= z, sf_while's C-string loop), has form RG_CREAD: one byte that
// load8 may read (never store8: the string's 0 must stay).
const RG_CSTR = 4;
const RG_CREAD = 5;
// Cursor facts i <= z(p) in safety.tl's relation table: i to p + RG_CSREL.
const RG_CSREL = 6 * SYM_CAP;
const RG_CSKMAX = 1048576;
var rg_pcstr: u64;
var rg_csn: [u64; SYM_CAP];
// Per global array: the index of its first 0 byte plus one, when the
// program never names it outside a C-string argument (0: not such).
var rg_cz: [u64; SYM_CAP];
// rg_cs_attr's results: the parameter's symbol and K.
var rg_csq: u64;
var rg_csk: u64;
// rg_cs_pos's argument index.
var rg_csix: u64;
var rg_csmc: [u8; 16] = "mem_copy";

// Function j's (symbol y) @cstr(p, K): p's parameter index (rg_csq its
// symbol, rg_csk K), else SF_NONE.
@total fn rg_cs_attr(j: u64, y: u64) -> u64 {
    if y >= SYM_CAP {
        fail_at(1, 0);
    }
    let t = rg_csn[y];
    if t == 0 || t >= MAX_TOK - 4 {
        return SF_NONE;
    }
    if tok_kind[t] != TK_IDENT || !sf_isp(t + 1, P_COMMA) || !sf_isp(t + 3, P_RP) || sf_match(t - 1) != t + 3 {
        return SF_NONE;
    }
    let k = 0;
    let kt = t + 2;
    if tok_kind[kt] == TK_NUM {
        k = tok_val[kt];
    } else if tok_kind[kt] == TK_IDENT {
        let kv = tok_val[kt];
        if kv >= SYM_CAP {
            fail_at(1, 0);
        }
        if cn_def[kv] {
            k = cn_val[kv];
        }
    }
    if k == 0 || k > RG_CSKMAX {
        return SF_NONE;
    }
    let p = tok_val[t];
    if p >= SYM_CAP {
        fail_at(1, 0);
    }
    rg_csq = p;
    rg_csk = k;
    return rg_pof(j, p);
}

// After function i's (name s) parameters: its @cstr parameter's form.
fn rg_cstrs(i: u64, s: u64, line: u64) -> u64 {
    if s >= SYM_CAP || i >= SF_FN {
        fail_at(1, 0);
    }
    if rg_csn[s] == 0 {
        return 0;
    }
    let pk = rg_cs_attr(i, s);
    let p = rg_csq;
    if pk == SF_NONE || pk >= RG_PMAX || p >= SYM_CAP || es_spanp(s, p) {
        sf_viol(60, line);
        return 0;
    }
    if rg_cnt[p] != 0 || rg_addr[i] != 0 {
        // Assigned, or the function is called through its address (calls
        // the checker does not see): no form.
        return 0;
    }
    rg_fep[p] = rg_ep;
    rg_fk[p] = RG_CSTR;
    rg_fv[p] = 0;
    rg_fr[p] = p;
    rg_fl[p] = rg_csk;
    return 0;
}

// Whether local x is a cursor of C-string parameter p (x <= z(p)) at x's
// version.
@total fn rg_cs_has(x: u64, p: u64) -> u64 {
    if x >= SYM_CAP || p >= SYM_CAP {
        return 0;
    }
    let i = 0;
    while i < sf_nrl fuel SF_REL {
        if sf_rla[i] == x && sf_rlb[i] == p + RG_CSREL && sf_rlva[i] == sf_ver[x] && sf_rlvb[i] == sf_ver[p] {
            return 1;
        }
        i = i + 1;
    }
    return 0;
}

// x is a cursor of p at x's and p's versions.
@total fn rg_cs_add(x: u64, p: u64) -> u64 {
    if sf_nrl < SF_REL {
        if x >= SYM_CAP || p >= SYM_CAP {
            fail_at(1, 0);
        }
        sf_rls[sf_nrl] = 0;
        sf_rlg[sf_nrl] = 0;
        sf_rla[sf_nrl] = x;
        sf_rlb[sf_nrl] = p + RG_CSREL;
        sf_rlva[sf_nrl] = sf_ver[x];
        sf_rlvb[sf_nrl] = sf_ver[p];
        sf_nrl = sf_nrl + 1;
    }
    return 0;
}

// p (form RG_CSTR, rg_xr p) plus local b: one readable byte when b is a
// cursor of p (rg_add).
@total fn rg_cs_add_ok(lv: u64, lr: u64, bs: u64, bk: u64) -> u64 {
    if lv == 0 && bk == 1 && bs != SF_NONE && lr < SYM_CAP && rg_cs_has(bs, lr) {
        rg_xk = RG_CREAD;
        rg_xv = 0;
        rg_xl = 0;
        rg_xr = lr;
        return 1;
    }
    return 0;
}

// A load8 at the argument at stack index a: proven at a C-string byte
// (RG_CREAD, or the string's first byte, which is at most its 0).
fn rg_raw_rd(a: u64) -> u64 {
    if a >= SF_ARGS {
        fail_at(1, 0);
    }
    let k = rg_ak[a];
    if sf_quiet == 0 && sf_infer == 0 && (k == RG_CREAD || (k == RG_CSTR && rg_av[a] == 0)) {
        let ic1 = rg_nraw;
        if ic1 >= T0_U64_MAX {
            fail_at(1, 0);
        }
        rg_nraw = ic1 + 1;
        return 1;
    }
    return rg_raw(a, 1);
}

// Whether the loop "while load8(p + i) != 0 fuel F" (condition tokens
// cs..ce-1, body bs..be) is a C-string loop: p a C-string parameter, i a
// local the body steps by exactly 1 once, ahead of every continue, and
// never assigns otherwise (sf_inc_ok). Sets rg_csq (p) and rg_csix (i).
fn rg_cs_loop(cs: u64, ce: u64, bs: u64, be: u64) -> u64 {
    if cs >= MAX_TOK - 9 || ce != cs + 8 {
        return 0;
    }
    if sf_tk(cs) != TK_IDENT || sf_ts(cs) != S_LOAD8 || !sf_isp(cs + 1, P_LP) || sf_tk(cs + 2) != TK_IDENT || !sf_isp(cs + 3, P_PLUS) || sf_tk(cs + 4) != TK_IDENT || !sf_isp(cs + 5, P_RP) || !sf_isp(cs + 6, P_NE) || sf_tk(cs + 7) != TK_NUM || sf_tv(cs + 7) != 0 {
        return 0;
    }
    let p = sf_ts(cs + 2);
    let x = sf_ts(cs + 4);
    if p >= SYM_CAP || x >= SYM_CAP || p == x || sf_loc[x] != 1 {
        return 0;
    }
    if rg_fep[p] != rg_ep || rg_ep == 0 || rg_fk[p] != RG_CSTR || rg_fr[p] != p || !rg_stable(p) {
        return 0;
    }
    if sf_inc_ok(x, bs, be, 0) != 1 {
        return 0;
    }
    rg_csq = p;
    rg_csix = x;
    return 1;
}

// Token t as an argument of a call (the whole argument): the callee's
// symbol, with its index in rg_csix, else SF_NONE.
@total fn rg_cs_pos(t: u64) -> u64 {
    if t < 2 || t >= MAX_TOK - 1 {
        return SF_NONE;
    }
    let last = t;
    if sf_tk(t) == TK_IDENT && sf_ts(t) == S_BUFADDR && sf_isp(t + 1, P_LP) {
        last = sf_match(t + 1);
        if last >= MAX_TOK - 1 {
            return SF_NONE;
        }
    }
    if !(sf_isp(t - 1, P_LP) || sf_isp(t - 1, P_COMMA)) || !(sf_isp(last + 1, P_COMMA) || sf_isp(last + 1, P_RP)) {
        return SF_NONE;
    }
    let u = t - 1;
    let d = 0;
    let ix = 0;
    let q = 0;
    while u > 0 && q < 65536 fuel 65536 {
        q = q + 1;
        if sf_isp(u, P_RP) || sf_isp(u, P_RS) {
            if d >= 65536 {
                return SF_NONE;
            }
            d = d + 1;
        } else if sf_isp(u, P_LS) || sf_isp(u, P_LB) || sf_isp(u, P_RB) || sf_isp(u, P_SEMI) {
            if d == 0 || sf_isp(u, P_LB) || sf_isp(u, P_RB) || sf_isp(u, P_SEMI) {
                return SF_NONE;
            }
            d = d - 1;
        } else if sf_isp(u, P_LP) {
            if d == 0 {
                if sf_tk(u - 1) != TK_IDENT {
                    return SF_NONE;
                }
                rg_csix = ix;
                return sf_ts(u - 1);
            }
            d = d - 1;
        } else if sf_isp(u, P_COMMA) && d == 0 {
            if ix >= 65536 {
                return SF_NONE;
            }
            ix = ix + 1;
        }
        u = u - 1;
    }
    return SF_NONE;
}

// Whether symbol f is named mem_copy.
@total fn rg_cs_ismc(f: u64) -> u64 {
    if f >= SYM_CAP {
        fail_at(1, 0);
    }
    if sym_len[f] != 8 {
        return 0;
    }
    let st = sym_start[f];
    if st >= POOL_CAP {
        return 0;
    }
    let i = 0;
    while i < 8 fuel 8 {
        let q = st + i;
        if q >= POOL_CAP {
            return 0;
        }
        if sym_pool[q] != rg_csmc[i] {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

// Whether the use of a global at token t is a C-string argument: the whole
// argument at a @cstr parameter, or bufaddr of it (or it) as mem_copy's
// source.
fn rg_cs_use(t: u64) -> u64 {
    let f = rg_cs_pos(t);
    if f == SF_NONE {
        return 0;
    }
    if f == S_BUFADDR {
        // bufaddr(g) as mem_copy's source
        if t < 2 || t >= MAX_TOK - 1 || !sf_isp(t + 1, P_RP) {
            return 0;
        }
        let f2 = rg_cs_pos(t - 2);
        if f2 == SF_NONE {
            return 0;
        }
        return rg_cs_at(f2, rg_csix);
    }
    return rg_cs_at(f, rg_csix);
}

// Whether argument ix of a call of f is a C-string argument: mem_copy's
// source or a @cstr parameter.
fn rg_cs_at(f: u64, ix: u64) -> u64 {
    if f >= SYM_CAP {
        fail_at(1, 0);
    }
    if rg_cs_ismc(f) {
        return ix == 1;
    }
    let j = sf_fi[f];
    if j == 0 || j > SF_FN || fn_def[f] == 0 {
        return 0;
    }
    let pk = rg_cs_attr(j - 1, f);
    return pk != SF_NONE && pk == ix;
}

// The globals C-string arguments may name (rg_cz), after pass 2.
fn rg_cs_scan() -> u64 {
    let n = t0_n_tok;
    if n > MAX_TOK {
        fail_at(1, 0);
    }
    let v = 0;
    while v < n_vr && v < MAX_VR fuel MAX_VR {
        let g = vr_sym[v];
        if g >= SYM_CAP {
            fail_at(1, 0);
        }
        rg_cz[g] = 0;
        let ty = gv_ty[g];
        if gv_def[g] && ty < MAX_TY && ty_kind[ty] == TYK_ARRN {
            ty = ty_resolve(ty);
        }
        let el = MAX_TY;
        if ty < MAX_TY && ty_kind[ty] == TYK_ARR {
            el = ty_a[ty];
        }
        if gv_def[g] && el < MAX_TY && ty_kind[el] == TYK_U8 {
            let sz = ty_size(ty);
            let init = vr_init[v];
            let z = 0;
            if init != 0 {
                if init > MAX_TOK {
                    fail_at(1, 0);
                }
                let s = tok_val[init - 1];
                let bl = tok_len[init - 1];
                z = bl;
                let k = 0;
                if s >= STR_CAP {
                    fail_at(1, 0);
                }
                while k < bl && k < STR_CAP fuel STR_CAP {
                    let q = s + k;
                    if q >= STR_CAP {
                        fail_at(1, 0);
                    }
                    if str_pool[q] == 0 && z == bl {
                        z = k;
                    }
                    k = k + 1;
                }
            }
            if z < sz && z < RG_CSKMAX {
                rg_cz[g] = z + 1;
            }
        }
        v = v + 1;
    }
    let t = 1;
    while t < n fuel MAX_TOK {
        if sf_tk(t) == TK_IDENT {
            let g = sf_ts(t);
            if g >= SYM_CAP {
                fail_at(1, 0);
            }
            if rg_cz[g] != 0 && !sf_iskw(t - 1, S_VAR) && !rg_cs_use(t) {
                rg_cz[g] = 0;
            }
        }
        t = t + 1;
    }
    return 0;
}

// A call of function j: its @cstr argument (rg_cs_scan, rg_cstrs).
fn rg_cs_call(j: u64, base: u64, na: u64, line: u64) -> u64 {
    if j >= MAX_FN {
        fail_at(1, 0);
    }
    let y = fl_sym[j];
    if y >= SYM_CAP {
        fail_at(1, 0);
    }
    if rg_csn[y] == 0 {
        return 0;
    }
    let pk = rg_cs_attr(j, y);
    if pk == SF_NONE || pk >= na || pk >= SF_ARGS || base >= SF_ARGS {
        return 0;
    }
    let k = rg_csk;
    let a = base + pk;
    if a >= SF_ARGS {
        fail_at(1, 0);
    }
    let ok = 0;
    let p = rg_ar[a];
    if rg_ak[a] == RG_CSTR && rg_av[a] == 0 && p < SYM_CAP {
        if rg_fep[p] == rg_ep && rg_fk[p] == RG_CSTR && rg_fr[p] == p && rg_fl[p] <= k {
            ok = 1;
        }
    }
    let t = rg_at[a];
    if t < MAX_TOK - 4 && sf_tk(t) == TK_IDENT && sf_ts(t) == S_BUFADDR && sf_isp(t + 1, P_LP) && sf_isp(t + 3, P_RP) {
        // bufaddr(g)
        t = t + 2;
        if !(sf_isp(t + 2, P_COMMA) || sf_isp(t + 2, P_RP)) {
            t = MAX_TOK;
        }
    } else if t < MAX_TOK - 1 && !(sf_isp(t + 1, P_COMMA) || sf_isp(t + 1, P_RP)) {
        t = MAX_TOK;
    }
    if ok == 0 && t < MAX_TOK - 1 && sf_tk(t) == TK_IDENT {
        let g = sf_ts(t);
        if g >= SYM_CAP {
            fail_at(1, 0);
        }
        if sf_loc[g] == 0 && gv_def[g] && rg_cz[g] != 0 && rg_cz[g] <= k {
            ok = 1;
        }
    }
    if sf_quiet == 0 && sf_infer == 0 {
        let ic3 = rg_ncall;
        let ns = rg_nspc;
        let nk = rg_nspan;
        if ic3 >= T0_U64_MAX || ns >= T0_U64_MAX || nk >= T0_U64_MAX {
            fail_at(1, 0);
        }
        rg_ncall = ic3 + 1;
        rg_nspc = ns + 1;
        if ok {
            rg_nspan = nk + 1;
        }
    }
    sf_pv_ur(j, ok);
    sf_pv_us(j, ok);
    sf_sitek(ok, line, 19);
    return 0;
}

