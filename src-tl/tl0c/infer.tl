// tl0c inference (docs/ARCHITECTURE.md, "Checks on by default"): facts
// the checker would otherwise need by hand, found by abstract
// interpretation over the whole program, so unannotated functions check.
//
// @pre: every call is direct (tl0 has no function values; call2 runs
// generated machine code, never a tl0 function), so a function's callers
// are all known. Before the walks of tl0c/safety.tl, in_prepass walks every
// function once in reverse postorder of the call graph (callers before
// callees), quietly, with tl0c/safety.tl's interval prover, and joins each
// call's argument intervals per callee parameter. A function off every
// cycle that is called at least once then starts its walk (the prepass's
// and the real one) with each parameter in the join of what its callers
// pass, as if it carried that @pre (only when it carries no attribute: a
// written contract holds for any caller); on a cycle, or never called, a
// parameter is any u64. Callers come first, so a join is complete before
// its function is walked, and it holds at every call.
//
// @total: after its walk (postorder, so callees are done first), a
// function that is not @total or @trusted is inferred checked when every
// trap site in it is proven unreachable, it has no raw memory or syscall
// sites, it is off every cycle and every function it calls is checked
// (by default, @total, @trusted or inferred). Checked code may call it
// without 66. Facts only, but a + these walks prove cannot carry compiles
// without its jb trap (tl0c/safety.tl sf_pv_final).
//
// @range: a var without one is known in [0, hi] when every store to it
// in the program is (tl0c/safety.tl's stores report to in_store); the
// join is found by the prepass and used in the real walks.
//
// tlc infer0 prints each function's state and the totals (tl0c_infer0).

const IN_NP = 8;
const IN_PCAP = 524288;   // SF_FN * IN_NP

// Per callee parameter: the join of the argument intervals its calls pass;
// per function, its calls counted, whether it is inferred checked.
var in_lo: [u64; IN_PCAP];
var in_hi: [u64; IN_PCAP];
var in_nc: [u64; SF_FN];
var in_ok: [u8; SF_FN];
// The walked function called a function that is not checked.
var in_bad: u64;
// 1 while the prepass collects.
var in_on: u64;
// Per var: 1 + the upper bound its loads may assume, 0 no store seen,
// and whether it is unbounded; in_vr: 1 once loads may assume them (from
// the prepass's second round on). in_jhi, in_jtop: the same, joined over
// the stores of the round being walked. in_shi, in_stop: the first
// round's joins (loads assumed nothing), kept to fall back to.
var in_vhi: [u64; SYM_CAP];
var in_vtop: [u8; SYM_CAP];
var in_vr: u64;
var in_jhi: [u64; SYM_CAP];
var in_jtop: [u8; SYM_CAP];
var in_shi: [u64; SYM_CAP];
var in_stop: [u8; SYM_CAP];
// Per var: how often its guess was widened.
var in_wn: [u8; SYM_CAP];
// Widening thresholds: each const's value and that value - 1.
const IN_THR = 16384;
var in_thr: [u64; IN_THR];
@capacity(IN_THR, drop) var in_nthr: u64;
// Rounds that guess and check bounds (after the first), widenings per var.
const IN_ROUNDS = 12;
const IN_WIDEN = 3;
// Per function: the return interval its calls may assume in the prepass
// (in_raok 0: none), and how often it was widened.
var in_ralo: [u64; SF_FN];
var in_rahi: [u64; SF_FN];
var in_raok: [u8; SF_FN];
var in_rwn: [u8; SF_FN];
// The prepass's rounds walked, and 1 when its guesses were proven.
var in_nrnd: u64;
var in_proved: u64;

// Parameter k (from 0) of function i, symbol p: its interval on entry.
@total fn in_param(i: u64, k: u64, p: u64) -> u64 {
    let lo = 0;
    let hi = T0_U64_MAX;
    if i < SF_FN && k < IN_NP && sf_cyc[i] == 0 && in_nc[i] != 0 && in_open(i) {
        let q = i * IN_NP + k;
        if q < IN_PCAP {
            lo = in_lo[q];
            hi = in_hi[q];
        }
    }
    sf_assign(p, lo, hi);
    return 0;
}

// Whether function i's parameters may take inferred facts: only when it
// carries no attribute (checked by default or legacy). A written contract
// (@total, @bound, @run, @pre, @trusted, ...) must hold whoever calls it.
@total fn in_open(i: u64) -> u64 {
    if i >= SF_FN {
        fail_at(1, 0);
    }
    let fs = fl_sym[i];
    if fs >= SYM_CAP {
        fail_at(1, 0);
    }
    let a = sf_attr[fs];
    if sf_dflt[i] != 0 {
        if a < SF_A_TOTAL {
            fail_at(1, 0);
        }
        a = a - SF_A_TOTAL;
    }
    return a == 0;
}

// A call to function j whose na argument intervals start at base.
fn in_call(j: u64, base: u64, na: u64) -> u64 {
    if j >= SF_FN {
        return 0;
    }
    let fs = fl_sym[j];
    if fs >= SYM_CAP {
        fail_at(1, 0);
    }
    let a = sf_attr[fs];
    if (a & (SF_A_TOTAL | SF_A_TRUSTED)) == 0 && in_ok[j] == 0 {
        in_bad = 1;
    }
    if in_on == 0 {
        return 0;
    }
    let nc = in_nc[j];
    let first = nc == 0;
    if nc >= T0_U64_MAX {
        fail_at(1, 0);
    }
    in_nc[j] = nc + 1;
    let k = 0;
    while k < na && k < IN_NP fuel IN_NP {
        let q = j * IN_NP + k;
        let b = base + k;
        if q < IN_PCAP && b < SF_ARGS {
            if first {
                in_lo[q] = sf_asl[b];
                in_hi[q] = sf_ash[b];
            } else {
                in_lo[q] = sf_min(in_lo[q], sf_asl[b]);
                in_hi[q] = sf_max(in_hi[q], sf_ash[b]);
            }
        }
        k = k + 1;
    }
    return 0;
}

// Whether a call to j needs no 66: it is checked or inferred.
@total fn in_callee_ok(j: u64) -> u64 {
    return j < SF_FN && in_ok[j] != 0;
}

// Place roots: the var a place expression indexes into (+ 1, 0 none)
// and whether a field was taken on the way; they follow sf_prng.
const IN_FLD = 4611686018427387904;
var in_pb: u64;
var in_pf: u64;

@total fn in_glob(s: u64) -> u64 {
    // A scalar global the walk tracks like a local (sf_loc 3) is still one.
    return s < SYM_CAP && (sf_loc[s] == 0 || sf_loc[s] == 3) && gv_def[s] != 0;
}

@total fn in_scalar(s: u64) -> u64 {
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    let k = ty_kind[gv_ty[s]];
    return k == TYK_U8 || k == TYK_U64;
}

// The root of a lazy result about to be indexed or stored to, encoded.
@total fn in_root(k: u64) -> u64 {
    if k == SFK_NAME {
        if in_glob(sf_rsym) {
            let r = sf_rsym;
            if r >= T0_U64_MAX {
                fail_at(1, 0);
            }
            return r + 1;
        }
        return 0;
    }
    if k == SFK_PLACE {
        let b = in_pb;
        let f = in_pf;
        if f > 3 || b >= IN_FLD {
            fail_at(1, 0);
        }
        return b + f * IN_FLD;
    }
    return 0;
}

@total fn in_set_root(rt: u64) -> u64 {
    in_pf = rt / IN_FLD;
    in_pb = rt % IN_FLD;
    return 0;
}

// A field taken on lazy result k.
@total fn in_field(k: u64) -> u64 {
    if k != SFK_PLACE {
        in_pb = 0;
        if k == SFK_NAME && in_glob(sf_rsym) {
            let r = sf_rsym;
            if r >= T0_U64_MAX {
                fail_at(1, 0);
            }
            in_pb = r + 1;
        }
    }
    in_pf = 1;
    return 0;
}

// A store of a value at most hi to root rt (in_root's encoding).
@total fn in_store(rt: u64, hi: u64) -> u64 {
    if in_on == 0 || rt == 0 {
        return 0;
    }
    let m = rt % IN_FLD;
    if m == 0 {
        fail_at(1, 0);
    }
    let s = m - 1;
    if s >= SYM_CAP {
        return 0;
    }
    if hi >= T0_U64_MAX || rt >= IN_FLD {
        in_jtop[s] = 1;
    } else if in_jhi[s] < hi + 1 {
        in_jhi[s] = hi + 1;
    }
    return 0;
}

// A bare name passed to a call: a global array or struct passes its
// address, so anything may be stored into it.
@total fn in_escape(s: u64) -> u64 {
    if in_on != 0 && in_glob(s) && in_scalar(s) == 0 {
        if s >= SYM_CAP {
            fail_at(1, 0);
        }
        in_jtop[s] = 1;
    }
    return 0;
}

// The upper bound every store to var s kept (T0_U64_MAX unknown).
@total fn in_var_hi(s: u64) -> u64 {
    if in_vr == 0 || s >= SYM_CAP || in_vtop[s] != 0 {
        return T0_U64_MAX;
    }
    let v = in_vhi[s];
    if v == 0 {
        return T0_U64_MAX;
    }
    return v - 1;
}

// A load of global scalar s.
@total fn in_name_hi(s: u64) -> u64 {
    if in_glob(s) && in_scalar(s) {
        return in_var_hi(s);
    }
    return T0_U64_MAX;
}

// A load of the place just walked.
@total fn in_place_hi() -> u64 {
    if in_pf == 0 && in_pb != 0 {
        return in_var_hi(in_pb - 1);
    }
    return T0_U64_MAX;
}

// Before the walks of sf_check: callers first, quietly, collecting.
//
// Round 1 assumes nothing of loaded vars: its joins hold. Then the rounds
// guess and check: a var some store left unbounded is guessed at most 0,
// every round walks assuming the guesses for its loads and joins what its
// stores keep, and a var whose stores exceed its guess is widened to the
// next threshold (a const's value or that - 1, so a capacity N or an index
// below it), unbounded after IN_WIDEN widenings or past the largest. A
// round whose stores all keep within the guesses proves them (each store
// keeps its var's bound when every load does; a global starts at 0), and
// its joins, found under bounds that hold, hold too: they are the result.
// No such round within IN_ROUNDS: round 1's joins, walked once more so the
// parameter joins are found under bounds that hold.
fn in_prepass() -> u64 {
    in_thr_init();
    // Round 1's calls take the returns the walks before it found.
    let f0 = 0;
    while f0 < SF_FN fuel SF_FN {
        in_raok[f0] = sf_rtok[f0];
        in_ralo[f0] = sf_rtlo[f0];
        in_rahi[f0] = sf_rthi[f0];
        f0 = f0 + 1;
    }
    sf_quiet = 1;
    in_on = 1;
    in_vr = 0;
    in_round();
    let s = 0;
    while s < SYM_CAP fuel SYM_CAP {
        in_shi[s] = in_jhi[s];
        in_stop[s] = in_jtop[s];
        in_vhi[s] = in_jhi[s];
        in_vtop[s] = 0;
        if in_jtop[s] != 0 {
            in_vhi[s] = 1;
        }
        in_wn[s] = 0;
        s = s + 1;
    }
    let f = 0;
    while f < SF_FN fuel SF_FN {
        in_raok[f] = sf_rtok[f];
        in_ralo[f] = sf_rtlo[f];
        in_rahi[f] = sf_rthi[f];
        in_rwn[f] = 0;
        f = f + 1;
    }
    in_vr = 1;
    let ok = 0;
    let r = 0;
    while r < IN_ROUNDS && ok == 0 fuel IN_ROUNDS {
        in_round();
        ok = in_widen_all();
        r = r + 1;
    }
    in_nrnd = r + 1;
    in_proved = ok;
    s = 0;
    while s < SYM_CAP fuel SYM_CAP {
        if ok != 0 {
            in_vhi[s] = in_jhi[s];
            in_vtop[s] = in_jtop[s];
        } else {
            in_vhi[s] = in_shi[s];
            in_vtop[s] = in_stop[s];
        }
        s = s + 1;
    }
    if ok == 0 {
        f = 0;
        while f < SF_FN fuel SF_FN {
            in_raok[f] = 0;
            f = f + 1;
        }
        in_round();
    }
    in_on = 0;
    sf_quiet = 0;
    sf_asp = 0;
    return 0;
}

// One quiet walk of every function, callers first, joining each store's
// bound per var (in_jhi, in_jtop) and each call's arguments per parameter.
fn in_round() -> u64 {
    let s = 0;
    while s < SYM_CAP fuel SYM_CAP {
        in_jhi[s] = 0;
        in_jtop[s] = 0;
        s = s + 1;
    }
    let f = 0;
    while f < SF_FN fuel SF_FN {
        in_nc[f] = 0;
        // Calls take the assumed returns until their callee is walked.
        sf_rtok[f] = in_raok[f];
        sf_rtlo[f] = in_ralo[f];
        sf_rthi[f] = in_rahi[f];
        f = f + 1;
    }
    let v = 0;
    while v < n_vr fuel MAX_VR {
        let y = vr_sym[v];
        if vr_init[v] != 0 && y < SYM_CAP {
            in_jtop[y] = 1;
        }
        v = v + 1;
    }
    let k = sf_nord;
    while k > 0 fuel SF_FN {
        k = k - 1;
        sf_walk(sf_ord[k]);
    }
    return 0;
}

// After a guessing round: 1 when every var's stores kept within its
// guess, else widen the vars that did not and return 0.
fn in_widen_all() -> u64 {
    let ok = 1;
    let s = 0;
    while s < SYM_CAP fuel SYM_CAP {
        let vh = in_vhi[s];
        let wn = in_wn[s];
        if in_vtop[s] == 0 && vh != 0 {
            let g = vh - 1;
            let j = in_jhi[s];
            if in_jtop[s] != 0 || wn >= IN_WIDEN {
                if in_jtop[s] != 0 || (j != 0 && j - 1 > g) {
                    in_vtop[s] = 1;
                    ok = 0;
                }
            } else if j != 0 && j - 1 > g {
                let w = in_widen(j - 1);
                if w >= T0_U64_MAX {
                    in_vtop[s] = 1;
                } else {
                    in_vhi[s] = w + 1;
                }
                in_wn[s] = wn + 1;
                ok = 0;
            }
        }
        s = s + 1;
    }
    let f = 0;
    while f < SF_FN fuel SF_FN {
        if in_raok[f] != 0 && sf_rtok[f] != 0 {
            if sf_rtlo[f] < in_ralo[f] {
                in_ralo[f] = 0;
                ok = 0;
            }
            if sf_rthi[f] > in_rahi[f] {
                ok = 0;
                let w = in_widen(sf_rthi[f]);
                let rwn = in_rwn[f];
                if rwn >= IN_WIDEN || w >= T0_U64_MAX {
                    in_raok[f] = 0;
                } else {
                    in_rahi[f] = w;
                    in_rwn[f] = rwn + 1;
                }
            }
        }
        f = f + 1;
    }
    return ok;
}

// The least threshold at least x (T0_U64_MAX none).
@total fn in_widen(x: u64) -> u64 {
    let b = T0_U64_MAX;
    let i = 0;
    while i < in_nthr && i < IN_THR fuel IN_THR {
        let t = in_thr[i];
        if t >= x && t < b {
            b = t;
        }
        i = i + 1;
    }
    return b;
}

@total fn in_thr_add(c: u64) -> u64 {
    if in_nthr < IN_THR {
        in_thr[in_nthr] = c;
        in_nthr = in_nthr + 1;
    }
    return 0;
}

@total fn in_thr_init() -> u64 {
    in_nthr = 0;
    let s = 0;
    while s < SYM_CAP fuel SYM_CAP {
        if cn_def[s] != 0 {
            let c = cn_val[s];
            if c < T0_U64_MAX {
                in_thr_add(c);
                if c > 0 {
                    in_thr_add(c - 1);
                }
            }
        }
        s = s + 1;
    }
    return 0;
}

// Before function i's real walk.
@total fn in_begin(i: u64) -> u64 {
    in_bad = 0;
    return 0;
}

// After function i's real walk (sf_func): is it inferred checked?
@total fn in_done(i: u64) -> u64 {
    if i >= SF_FN {
        return 0;
    }
    let fs = fl_sym[i];
    if fs >= SYM_CAP {
        fail_at(1, 0);
    }
    let a = sf_attr[fs];
    if (a & (SF_A_TOTAL | SF_A_TRUSTED)) == 0 && sf_nun[i] == 0 && sf_nraw[i] == 0 && sf_rec[i] == 0 && sf_cyc[i] == 0 && in_bad == 0 {
        in_ok[i] = 1;
    }
    return 0;
}

// ---- tlc infer0 ----

var in_cmd: [u8; 8] = "infer0";

@span(a, 8) fn in_is_infer0(a: u64) -> u64 {
    let i = 0;
    while i < 8 fuel 8 {
        if load8(a + i) != in_cmd[i] {
            return 0;
        }
        if in_cmd[i] == 0 {
            return 1;
        }
        i = i + 1;
    }
    return 0;
}

// The same passes as check0; one line per function,
//
//     f <file> <first line> <last line> <state> <name>
//
// state C checked (by default or @total), T @trusted, I inferred checked,
// U unchecked; then "infer fns N C c T t I i U u lines C lc T lt I li U lu".
fn tl0c_infer0() -> u64 {
    sf_rep = 1;
    read_all();
    asm_reset();
    lx_init();
    t0_lex();
    t0_enum();
    t0_scope();
    decls();
    en_post();
    gen_program();
    sf_check();
    let nc = 0;
    let nt = 0;
    let ni = 0;
    let nu = 0;
    let lc = 0;
    let lt = 0;
    let li = 0;
    let lu = 0;
    let i = 0;
    while i < n_fl && i < SF_FN fuel SF_FN {
        let s = fl_sym[i];
        if s >= SYM_CAP {
            fail_at(1, 0);
        }
        let a = sf_attr[s];
        let ft = fl_tok[i];
        let bt = sf_be[i];
        if ft >= MAX_TOK || bt >= MAX_TOK {
            fail_at(1, 0);
        }
        let l0 = tok_line[ft];
        let l1 = tok_line[bt];
        if l1 < l0 {
            fail_at(1, 0);
        }
        let dl = l1 - l0;
        if dl >= MAX_SRC {
            fail_at(1, 0);
        }
        if nc >= SF_FN || nt >= SF_FN || ni >= SF_FN || nu >= SF_FN {
            fail_at(1, 0);
        }
        if lc >= 0x4000000000000000 || lt >= 0x4000000000000000 || li >= 0x4000000000000000 || lu >= 0x4000000000000000 {
            fail_at(1, 0);
        }
        let n = dl + 1;
        let c = 'U';
        if (a & SF_A_TOTAL) != 0 {
            c = 'C';
            nc = nc + 1;
            lc = lc + n;
        } else if (a & SF_A_TRUSTED) != 0 {
            c = 'T';
            nt = nt + 1;
            lt = lt + n;
        } else if in_ok[i] != 0 {
            c = 'I';
            ni = ni + 1;
            li = li + n;
        } else {
            nu = nu + 1;
            lu = lu + n;
        }
        put('f');
        put(' ');
        put_num(sf_file_of(fl_tok[i]));
        put(' ');
        put_num(l0);
        put(' ');
        put_num(l1);
        put(' ');
        put(c);
        put(' ');
        sf_put_name(s);
        put(10);
        i = i + 1;
    }
    put('i');
    put('n');
    put('f');
    put('e');
    put('r');
    put(' ');
    put_num(n_fl);
    put(' ');
    put_num(nc);
    put(' ');
    put_num(nt);
    put(' ');
    put_num(ni);
    put(' ');
    put_num(nu);
    put(' ');
    put_num(lc);
    put(' ');
    put_num(lt);
    put(' ');
    put_num(li);
    put(' ');
    put_num(lu);
    put(10);
    // "bounds R P B": the prepass's rounds, 1 when its guesses were
    // proven, the vars whose loads take a bound.
    let nb = 0;
    let s = 0;
    while s < SYM_CAP fuel SYM_CAP {
        if in_vtop[s] == 0 && in_vhi[s] != 0 {
            if nb >= SYM_CAP {
                fail_at(1, 0);
            }
            nb = nb + 1;
        }
        s = s + 1;
    }
    put('b');
    put('o');
    put('u');
    put('n');
    put('d');
    put('s');
    put(' ');
    put_num(in_nrnd);
    put(' ');
    put_num(in_proved);
    put(' ');
    put_num(nb);
    put(10);
    flush();
    return 0;
}
@halts("the compiler: a bad program or a full table stops it with its error code");
