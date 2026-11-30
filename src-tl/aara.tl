// AARA for tl-ledger (docs/HILLCLIMB.md 3.3, "Implemented: aara"): each
// op's worst-path cost as a vector over (sload, sstore, keccak, log, ops)
// that is a linear function of the sizes of its list parameters
// ('xs: list[T; <= N]', or the older 'xs: T[N]') and of its walks, printed
// by tlc cost and checked against a 'cost (RES C + K * len(xs), ..)' clause
// by tlc cost and tlc check. The forms, the clause's parser and the check
// of a stated form against the inferred one are lin.tl's (built before
// this file); this file maps the clause's words to resources and its
// len(X) to the op's sizes.
//
// The resources, as check.tl's cost_stmt counts storage operations: sload
// is a read of a non-extern cell (in an expression, a condition, a key, or
// the read of += and -=), sstore a write, keccak one map-key hash per map
// level of every storage access (m[a] one, m[a][b] two: the EVM slot
// derivation; gen0 may reuse a slot it derived, so it is an upper bound),
// log one per 'node event OP' declaration ('each XS' one per element,
// 'when P N' declarations of one P at most one N's), ops sload + sstore
// (check.tl's 'cost N' unit, which the cross-check compares). Host code
// (node hook, emit and input hosts) is outside the bound; an op with an
// emit host prints '+ host' on its log term.
//
// Inference: the typing rules emit linear constraints over potential
// annotations, one variable per program point that joins paths (the op's
// entry, the join after an if, a loop's continuation and its body's entry,
// the op's end), plus one per size: P_x, the potential per element of x.
// A row reads
//   v_head >= v_t1 + .. + v_tk + c   (c the costs of the code between)
// for each resource:
//   straight-line code   entry >= next + cost         (a tick)
//   if C A B             cur >= A's first + cost(C), the same for B, and
//                        each branch's end >= the join (sharing: both
//                        branches start from cur's potential)
//   for x in xs { B }    cur >= I + cost, I the potential after the loop
//                        (the invariant); the body is judged from its own
//                        entry pi to 0 (it is translation-invariant), and
//                        P_xs >= the sum of the pi of xs's loops:
//                        | q + |xs| * pi -> q
//   walk v from H next N { B }  as a for over a size of its own (|v|, the
//                        walk's length, which no input bounds), the head
//                        H read before it and NEXT's read in each pass
// The bound is B(n) = v_entry + sum P_x * |x|. Every row has only positive
// terms and the rows have no cycle, so the least solution exists; the
// solver (aa_solve, untrusted) finds it by Kleene iteration. Two checks
// decide what is printed: every row holds at the solution in exact
// arithmetic (aa_primal: that alone makes B sound, AARA's soundness for
// this rule set), and, where the op has at most 63 variables, prover.tl's
// Fourier-Motzkin proves from the rows alone that every integer annotation
// has v_entry and each P_x at least the solution's (aa_certify: it is the
// least). A stated clause is checked with the same prover (lin.tl ln_ge):
// S(n) - B(n) >= 0 for every 0 <= |x| <= N. A clause entry is a resource
// and terms N, K * len(X), len(X) * K or len(X), joined by + in any order
// (so "RES C + K * len(X)" and tl0c's order "len(X) * K + C" both read).
//
// Diagnostics (error[cost]: E170..E178): 170 a malformed clause, 171 an
// unknown resource, 172 len(X) of a name that is not a sized list or walk
// of the op, 173 a stated bound below the inferred one, 174 a resource
// stated twice, 175 a log bound on an op whose logs a host emits, 176 a
// limit of the analysis, 177 the inferred ops below check.tl's worst path
// (an AARA bug), 178 a solution its own certificate check refuses.

const AA_NR = 5;
const AA_MAXV = 2048;
const AA_MAXV5 = 10240;
const AA_MAXROW = 4096;
const AA_MAXROW5 = 20480;
const AA_MAXT = 8192;
const AA_MAXS = 16;
const AA_LV = 64;
const AA_LV5 = 320;
const AA_EDEP = 300;
const AA_INF = LN_INF;
const AA_TXT = 704;
// Fourier-Motzkin certification: at most this many variables (prover.tl's
// columns, one is the constant).
const AA_FMV = 63;
const AA_LV1 = 63;
const AA_TOKS1 = MAX_TOKS - 1;
const AA_TOKS2 = MAX_TOKS - 2;
// Kleene passes: one per variable on the longest chain of rows, and one more.
const AA_PASSES = 2050;

// Rows: head, terms aa_tv[aa_rt0 .. aa_rt0 + aa_rnt], costs aa_rc[r * 5 + k].
var aa_rh: [u64; AA_MAXROW];
var aa_rt0: [u64; AA_MAXROW];
var aa_rnt: [u64; AA_MAXROW];
var aa_rc: [u64; AA_MAXROW5];
var aa_nrow: u64;
var aa_tv: [u64; AA_MAXT];
var aa_nt: u64;
var aa_nv: u64;
var aa_val: [u64; AA_MAXV5];
// Pending costs per nesting level (aa_gen's).
var aa_acc: [u64; AA_LV5];
// 1 once a table or nesting limit was hit (the op gets no bound).
var aa_over: u64;
// The op's sizes: parameter index (NIL for a walk), name, bound (AA_INF
// for a walk), potential variable.
var aa_sp: [u64; AA_MAXS];
var aa_ss: [u64; AA_MAXS];
var aa_se: [u64; AA_MAXS];
var aa_sn: [u64; AA_MAXS];
var aa_sv: [u64; AA_MAXS];
var aa_ns: u64;
// Loop potentials summed into a size's P (aa_lt the size, aa_lv the var).
var aa_lt: [u64; AA_MAXV];
var aa_lv: [u64; AA_MAXV];
var aa_nl: u64;
// 1 when the op has a loop or a walk; 1 when a host emits its logs.
var aa_loops: u64;
var aa_host: u64;
// The stated clause: per resource whether stated, and its form, lin.tl's
// form AA_LS + k; the inferred bound's is AA_LB + k. lin.tl's box holds
// the op's sizes (aa_box).
const AA_LS = 0;
const AA_LB = 5;
var aa_cs: [u64; AA_NR];
// 1 when the Fourier-Motzkin certificate held for every resource.
var aa_cert: u64;
// Errors reported (tlc cost's and tlc check's exit status).
var aa_nerr: u64;

var aa_txt: [u8; AA_TXT] = "sload\0sstore\0keccak\0log\0ops\0: op \0: \0 (worst path)\0 + \0len(\0)\0, \0:\0: error[cost]: E\0 a malformed cost clause: expected 'RESOURCE N [+ K * len(X)] ..' at '\0 an unknown resource '\0' (sload, sstore, keccak, log or ops)\0 len(\0) does not name a sized list or walk of the op\0 states \0, below the inferred \0 at \0 = \0 large\0 states a resource twice: \0 states its log bound, but a host emits its logs\0 the cost analysis's limit (tables or nesting)\0 the inferred ops are below check.tl's worst path \0 (an AARA bug)\0 the solution fails its certificate check (an AARA bug)\0 + host\0; the checker's worst feasible path does \0; not certified least (\0 variables)\0each\0when\0event\0emit\0len\0list\0facts\0";

// The offset of the n-th string of aa_txt and its length, into aa_so/aa_sl.
var aa_so: u64;
var aa_sl: u64;
@total fn aa_sat(n: u64) -> u64 {
    let i = 0;
    let k = 0;
    while k < n && i < AA_TXT fuel AA_TXT {
        if aa_txt[i] == 0 {
            k = k + 1;
        }
        i = i + 1;
    }
    aa_so = i;
    let l = 0;
    while i < AA_TXT && aa_txt[i] != 0 fuel AA_TXT {
        i = i + 1;
        l = l + 1;
    }
    aa_sl = l;
    return 0;
}

// Print the n-th string of aa_txt.
@total fn aa_s(n: u64) -> u64 {
    aa_sat(n);
    let i = aa_so;
    let k = 0;
    while k < aa_sl && i < AA_TXT fuel AA_TXT {
        put(aa_txt[i]);
        i = i + 1;
        k = k + 1;
    }
    return 0;
}

// 1 if token t is an identifier spelled as string n of aa_txt.
@total fn aa_tok_is(t: u64, n: u64) -> u64 {
    if t >= MAX_TOKS {
        return 0;
    }
    if tk_tag[t] != T_IDENT {
        return 0;
    }
    aa_sat(n);
    let s = tk_s[t];
    let e = tk_e[t];
    let l = aa_sl;
    if e < s || e - s != l || l > 64 || s >= MAX_SRC {
        return 0;
    }
    let i = 0;
    while i < l fuel 64 {
        let a = s + i;
        let b = aa_so + i;
        if a >= MAX_SRC || b >= AA_TXT {
            return 0;
        }
        if src[a] != aa_txt[b] {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

// 1 if tokens a and b have the same text.
@total fn aa_tok_eq(a: u64, b: u64) -> u64 {
    if a >= MAX_TOKS || b >= MAX_TOKS {
        return 0;
    }
    return src_eq(tk_s[a], tk_e[a], tk_s[b], tk_e[b]);
}

// Print the program's path: tlc's path argument (a, from sys_argv(2)), whose
// bytes sys_argv left in sys.tl's sys_arg (tlc cost and tlc check read no
// other argument before aara.tl prints).
@total fn aa_path(a: u64) -> u64 {
    let i = 0;
    while i < 4096 && sys_arg[i] != 0 fuel 4096 {
        put(sys_arg[i]);
        i = i + 1;
    }
    return 0;
}

@total fn aa_sat_add(a: u64, b: u64) -> u64 {
    if a >= AA_INF || b >= AA_INF {
        return AA_INF;
    }
    let s = a + b;
    if s >= AA_INF {
        return AA_INF;
    }
    return s;
}

// ---- constraint tables ----

@total fn aa_newvar() -> u64 {
    let v = aa_nv;
    if v >= AA_MAXV {
        aa_over = 1;
        return 0;
    }
    aa_nv = v + 1;
    return v;
}

// A row head >= the terms aa_term adds + the costs at level l (none for
// l = AA_LV); its index, NIL when the table is full.
@total fn aa_row(head: u64, l: u64) -> u64 {
    let r = aa_nrow;
    if r >= AA_MAXROW {
        aa_over = 1;
        return NIL;
    }
    aa_nrow = r + 1;
    aa_rh[r] = head;
    aa_rt0[r] = aa_nt;
    aa_rnt[r] = 0;
    let k = 0;
    while k < AA_NR fuel AA_NR {
        let c = 0;
        if l < AA_LV {
            c = aa_acc[l * AA_NR + k];
        }
        aa_rc[r * AA_NR + k] = c;
        k = k + 1;
    }
    return r;
}

// Add var v (NIL: none) to the terms of row r, the last row made.
@total fn aa_term(r: u64, v: u64) -> u64 {
    if r >= AA_MAXROW || v == NIL {
        return 0;
    }
    let t = aa_nt;
    if t >= AA_MAXT {
        aa_over = 1;
        return 0;
    }
    aa_tv[t] = v;
    aa_nt = t + 1;
    let n = aa_rnt[r];
    if n >= AA_MAXT {
        aa_over = 1;
        return 0;
    }
    aa_rnt[r] = n + 1;
    return 0;
}

// A row head >= v + the costs at level l.
@total fn aa_edge(head: u64, v: u64, l: u64) -> u64 {
    let r = aa_row(head, l);
    aa_term(r, v);
    return r;
}

@total fn aa_zero(l: u64) -> u64 {
    if l >= AA_LV {
        fail(K_LIMIT, 0);
    }
    let k = 0;
    while k < AA_NR fuel AA_NR {
        aa_acc[l * AA_NR + k] = 0;
        k = k + 1;
    }
    return 0;
}

// Level d's costs = level l's.
@total fn aa_copy(d: u64, l: u64) -> u64 {
    if l >= AA_LV || d >= AA_LV {
        fail(K_LIMIT, 0);
    }
    let k = 0;
    while k < AA_NR fuel AA_NR {
        aa_acc[d * AA_NR + k] = aa_acc[l * AA_NR + k];
        k = k + 1;
    }
    return 0;
}

// Add n of resource k at level l.
@total fn aa_add(l: u64, k: u64, n: u64) -> u64 {
    if l >= AA_LV || k >= AA_NR {
        fail(K_LIMIT, 0);
    }
    let i = l * AA_NR + k;
    aa_acc[i] = aa_sat_add(aa_acc[i], n);
    return 0;
}

// A storage read (w 0) or write (w 1) of state st at level l: its
// operation and one keccak per map level.
@total fn aa_access(l: u64, st: u64, w: u64) -> u64 {
    if st >= MAX_STATES {
        fail(K_LIMIT, 0);
    }
    if st_ext[st] {
        return 0;
    }
    if w {
        aa_add(l, 1, 1);
    } else {
        aa_add(l, 0, 1);
    }
    aa_add(l, 4, 1);
    let kd = st_kind[st];
    if kd > 2 {
        kd = 2;
    }
    aa_add(l, 2, kd);
    return 0;
}

// ---- costs of keys, expressions, conditions, statements ----

// Reads of evaluating KeyRef k (check.tl cost_key's), at level l.
@rec(AA_EDEP) fn aa_key(dep: u64, l: u64, k: u64) -> u64 {
    if dep == 0 {
        aa_over = 1;
        return 0;
    }
    if k == NO_KEY || k < KEY_CELL {
        return 0;
    }
    if k < KEY_SCALAR {
        // a map cell keyed by a parameter: one level
        let ks = (k - KEY_CELL) >> 3;
        if ks >= MAX_STATES {
            fail(K_LIMIT, 0);
        }
        if st_ext[ks] {
            return 0;
        }
        aa_add(l, 0, 1);
        aa_add(l, 4, 1);
        aa_add(l, 2, 1);
        return 0;
    }
    if k < KEY_NODE {
        return aa_access(l, k - KEY_SCALAR, 0);
    }
    let n = k - KEY_NODE;
    if n >= MAX_KNODES {
        fail(K_LIMIT, 0);
    }
    aa_access(l, kn_st[n], 0);
    aa_key(dep - 1, l, kn_k0[n]);
    return aa_key(dep - 1, l, kn_k1[n]);
}

// Reads of evaluating expression id (check.tl cost_expr's), at level l.
@rec(AA_EDEP) fn aa_expr(dep: u64, l: u64, id: u64) -> u64 {
    if dep == 0 {
        aa_over = 1;
        return 0;
    }
    if id >= MAX_EXPRS {
        fail(K_LIMIT, 0);
    }
    let k = ek[id];
    if k == 3 {
        return aa_access(l, e_a[id], 0);
    }
    if k == 4 {
        aa_access(l, e_a[id], 0);
        aa_key(AA_EDEP, l, e_b[id]);
        return aa_key(AA_EDEP, l, e_c[id]);
    }
    if k == 5 || k == 6 || k == 11 || k == 12 {
        aa_expr(dep - 1, l, e_a[id]);
        return aa_expr(dep - 1, l, e_b[id]);
    }
    if k == 9 || k == 10 {
        return aa_expr(dep - 1, l, e_a[id]);
    }
    return 0;
}

// A condition's atoms (every one, as check.tl cost_atoms counts them).
@total fn aa_atoms(l: u64, a0: u64, n: u64) -> u64 {
    let k = a0;
    let c = 0;
    while c < n && k < MAX_ATOMS fuel MAX_ATOMS {
        if ak[k] == 0 {
            aa_expr(AA_EDEP, l, a_y[k]);
            aa_expr(AA_EDEP, l, a_z[k]);
        }
        k = k + 1;
        c = c + 1;
    }
    return 0;
}

// Statement s's own costs at level l (an if's condition; a loop's none).
@total fn aa_stmt(l: u64, s: u64) -> u64 {
    if s >= MAX_STMTS {
        fail(K_LIMIT, 0);
    }
    let t = sk[s];
    if t == 0 || t == 3 {
        return aa_atoms(l, s_a[s], s_b[s]);
    }
    if t == 1 {
        return aa_expr(AA_EDEP, l, s_b[s]);
    }
    if t == 2 {
        aa_expr(AA_EDEP, l, s_f[s]);
        if s_a[s] != 0 {
            aa_key(AA_EDEP, l, s_c[s]);
            aa_key(AA_EDEP, l, s_d[s]);
        }
        if s_e[s] != 0 {
            aa_access(l, s_b[s], 0);
        }
        return aa_access(l, s_b[s], 1);
    }
    return 0;
}

// ---- sizes ----

// A size for parameter p (NIL: a walk) named src[s..e] with bound n.
@total fn aa_size(p: u64, s: u64, e: u64, n: u64) -> u64 {
    let i = aa_ns;
    if i >= AA_MAXS {
        aa_over = 1;
        return NIL;
    }
    aa_ns = i + 1;
    aa_sp[i] = p;
    aa_ss[i] = s;
    aa_se[i] = e;
    aa_sn[i] = n;
    aa_sv[i] = aa_newvar();
    return i;
}

// Loop potential var v counts towards size i's P.
@total fn aa_reg(i: u64, v: u64) -> u64 {
    if i == NIL {
        aa_over = 1;
        return 0;
    }
    let n = aa_nl;
    if n >= AA_MAXV {
        aa_over = 1;
        return 0;
    }
    aa_lt[n] = i;
    aa_lv[n] = v;
    aa_nl = n + 1;
    return 0;
}

// The size of the op's array parameter p (its index in the op), or NIL.
@total fn aa_size_of(p: u64) -> u64 {
    let i = 0;
    while i < aa_ns && i < AA_MAXS fuel AA_MAXS {
        if aa_sp[i] == p {
            return i;
        }
        i = i + 1;
    }
    return NIL;
}

// The size named like token t (a list parameter's or a walk's), or NIL.
@total fn aa_size_named(t: u64) -> u64 {
    if t >= MAX_TOKS {
        return NIL;
    }
    let i = 0;
    while i < aa_ns && i < AA_MAXS fuel AA_MAXS {
        if src_eq(aa_ss[i], aa_se[i], tk_s[t], tk_e[t]) {
            return i;
        }
        i = i + 1;
    }
    return NIL;
}

// The size named src[s..e], or NIL.
@total fn aa_size_span(s: u64, e: u64) -> u64 {
    let i = 0;
    while i < aa_ns && i < AA_MAXS fuel AA_MAXS {
        if src_eq(aa_ss[i], aa_se[i], s, e) {
            return i;
        }
        i = i + 1;
    }
    return NIL;
}

// lin.tl's box: the op's sizes, each list's bound N (a walk's unbounded)
// and name.
@total fn aa_box() -> u64 {
    let n = aa_ns;
    if n > AA_MAXS {
        n = AA_MAXS;
    }
    ln_box(n);
    let i = 0;
    while i < n && i < AA_MAXS fuel AA_MAXS {
        ln_bound(i, aa_sn[i]);
        ln_name(i, aa_ss[i], aa_se[i]);
        i = i + 1;
    }
    return 0;
}

// ---- the typing rules ----

// Block s of op o from potential variable entry, with level l's costs
// pending, to exit (NIL: 0). An if's branches are a level deeper; loops
// are at the op's top level (parse.tl for_stmt), and their bodies start a
// level of their own.
@rec(AA_LV) fn aa_gen(dep: u64, l: u64, o: u64, s: u64, entry: u64, exit: u64) -> u64 {
    if dep == 0 || l >= AA_LV1 {
        aa_over = 1;
        return 0;
    }
    let cur = entry;
    let fk = 0;
    while fk < MAX_STMTS && s < MAX_STMTS fuel MAX_STMTS {
        let t = sk[s];
        if t == 3 {
            aa_stmt(l, s);
            let j = aa_newvar();
            aa_copy(l + 1, l);
            aa_gen(dep - 1, l + 1, o, s_c[s], cur, j);
            aa_copy(l + 1, l);
            aa_gen(dep - 1, l + 1, o, s_d[s], cur, j);
            aa_zero(l);
            cur = j;
        } else if t == 4 {
            aa_loops = 1;
            let sz = NIL;
            if s_b[s] == NIL {
                // a walk: its head's read, then a size of its own
                aa_expr(AA_EDEP, l, s_wh[s]);
                if o >= MAX_OPS {
                    fail(K_LIMIT, 0);
                }
                let pk = op_p0[o] + s_a[s];
                if pk >= MAX_ALL_PARAMS {
                    fail(K_LIMIT, 0);
                }
                sz = aa_size(NIL, pa_s[pk], pa_e[pk], AA_INF);
            } else {
                sz = aa_size_of(s_b[s]);
            }
            let iv = aa_newvar();
            aa_edge(cur, iv, l);
            aa_zero(l);
            let pv = aa_newvar();
            aa_reg(sz, pv);
            aa_zero(l + 1);
            let bx = NIL;
            if s_b[s] == NIL {
                // NEXT's read after each pass
                bx = aa_newvar();
                aa_access(l + 1, s_wn[s], 0);
                aa_row(bx, l + 1);
                aa_zero(l + 1);
            }
            aa_gen(dep - 1, l + 1, o, s_c[s], pv, bx);
            cur = iv;
        } else {
            aa_stmt(l, s);
        }
        s = s_next[s];
        fk = fk + 1;
    }
    aa_edge(cur, exit, l);
    aa_zero(l);
    return 0;
}

// ---- logs: node event declarations ----

// Each op's name token (NIL: none), found in one pass over the tokens the
// first time it is asked (ops and tokens are both in source order).
var aa_otok: [u64; MAX_OPS];
var aa_oix: u64;
@total fn aa_op_tok(o: u64) -> u64 {
    if o >= MAX_OPS {
        fail(K_LIMIT, 0);
    }
    if !aa_oix {
        aa_oix = 1;
        let i = 0;
        while i < MAX_OPS fuel MAX_OPS {
            aa_otok[i] = NIL;
            i = i + 1;
        }
        let k = 0;
        let t = 0;
        while t < n_tok && t < MAX_TOKS && k < n_ops && k < MAX_OPS fuel MAX_TOKS {
            if tk_tag[t] == T_IDENT && tk_s[t] == op_s[k] {
                aa_otok[k] = t;
                k = k + 1;
            }
            t = t + 1;
        }
    }
    return aa_otok[o];
}

// 1 if node declaration j is 'node W OP ..' for word W (string w: event
// or emit) and op o.
@total fn aa_nd_for(j: u64, w: u64, o: u64) -> u64 {
    if j >= MAX_NODE || o >= MAX_OPS {
        return 0;
    }
    let t = nd_t[j];
    if t + 1 >= MAX_TOKS {
        return 0;
    }
    if !aa_tok_is(t, w) || tk_tag[t + 1] != T_IDENT {
        return 0;
    }
    return src_eq(tk_s[t + 1], tk_e[t + 1], op_s[o], op_e[o]);
}

// Event declaration j's tail after its topic list: the size its 'each'
// names (NIL: none), and its 'when' parameter's and value's tokens (NIL:
// none), into aa_eeach, aa_ewp, aa_ewn.
var aa_eeach: u64;
var aa_ewp: u64;
var aa_ewn: u64;
@total fn aa_ev_tail(j: u64) -> u64 {
    aa_eeach = NIL;
    aa_ewp = NIL;
    aa_ewn = NIL;
    if j >= MAX_NODE {
        return 0;
    }
    let t = nd_t[j];
    let e = nd_end[j];
    let d = 0;
    let seen = 0;
    while t < e && t < AA_TOKS2 fuel MAX_TOKS {
        if tk_tag[t] == T_LPAREN && d < MAX_TOKS {
            d = d + 1;
            seen = 1;
        } else if tk_tag[t] == T_RPAREN && d > 0 {
            d = d - 1;
        } else if d == 0 && seen {
            if aa_tok_is(t, 34) {
                aa_eeach = aa_size_named(t + 1);
                if aa_eeach == NIL {
                    // each over no sized list of the op: no bound
                    aa_over = 1;
                }
            } else if aa_tok_is(t, 35) {
                aa_ewp = t + 1;
                aa_ewn = t + 2;
            }
        }
        t = t + 1;
    }
    return 0;
}

// 1 if no event declaration of op o before j has when-parameter like
// token wp (and, when wn != NIL, value like wn; when sz != NIL, each over
// size sz).
@total fn aa_first_when(o: u64, j: u64, wp: u64, wn: u64, sz: u64) -> u64 {
    let i = 0;
    while i < j && i < MAX_NODE fuel MAX_NODE {
        if aa_nd_for(i, 36, o) {
            aa_ev_tail(i);
            if aa_ewp != NIL && aa_tok_eq(aa_ewp, wp) && (wn == NIL || aa_tok_eq(aa_ewn, wn)) && (sz == NIL || aa_eeach == sz) {
                return 0;
            }
        }
        i = i + 1;
    }
    return 1;
}

// The number of op o's event declarations from j on with when wp == wn and
// each over sz (NIL: no each).
@total fn aa_when_count(o: u64, j: u64, wp: u64, wn: u64, sz: u64) -> u64 {
    let c = 0;
    let i = j;
    while i < n_nd && i < MAX_NODE fuel MAX_NODE {
        if aa_nd_for(i, 36, o) {
            aa_ev_tail(i);
            if aa_ewp != NIL && aa_tok_eq(aa_ewp, wp) && aa_tok_eq(aa_ewn, wn) && aa_eeach == sz && c < MAX_NODE {
                c = c + 1;
            }
        }
        i = i + 1;
    }
    return c;
}

// The group variable of (when-parameter wp, size sz), made and counted in
// sz's P the first time.
var aa_gw: [u64; MAX_NODE];
var aa_gv: [u64; MAX_NODE];
var aa_gz: [u64; MAX_NODE];
var aa_ng: u64;
@total fn aa_group_var(wp: u64, sz: u64) -> u64 {
    let i = 0;
    while i < aa_ng && i < MAX_NODE fuel MAX_NODE {
        if aa_tok_eq(aa_gw[i], wp) && aa_gz[i] == sz {
            return aa_gv[i];
        }
        i = i + 1;
    }
    let g = aa_newvar();
    let n = aa_ng;
    if n >= MAX_NODE {
        aa_over = 1;
        return g;
    }
    aa_gw[n] = wp;
    aa_gz[n] = sz;
    aa_gv[n] = g;
    aa_ng = n + 1;
    aa_reg(sz, g);
    return g;
}

// Op o's declarations with when-parameter wp (the first is j0), from
// potential cur to jv with level 0's costs pending: for each value, cur >=
// jv + its plain declarations' logs; its 'each' logs per size into a group
// variable G >= each value's (at most one value fires), G counted in the
// size's P.
@total fn aa_when_group(o: u64, j0: u64, wp: u64, cur: u64, jv: u64) -> u64 {
    let j = j0;
    while j < n_nd && j < MAX_NODE fuel MAX_NODE {
        if aa_nd_for(j, 36, o) {
            aa_ev_tail(j);
            if aa_ewp != NIL && aa_tok_eq(aa_ewp, wp) {
                let wn = aa_ewn;
                let sz = aa_eeach;
                if aa_first_when(o, j, wp, wn, NIL) {
                    let c = aa_when_count(o, j, wp, wn, NIL);
                    aa_copy(1, 0);
                    aa_add(1, 3, c);
                    aa_edge(cur, jv, 1);
                }
                if sz != NIL && aa_first_when(o, j, wp, wn, sz) {
                    let g = aa_group_var(wp, sz);
                    let c2 = aa_when_count(o, j, wp, wn, sz);
                    let pv = aa_newvar();
                    aa_zero(1);
                    aa_add(1, 3, c2);
                    aa_row(pv, 1);
                    aa_edge(g, pv, AA_LV);
                }
            }
        }
        j = j + 1;
    }
    aa_zero(1);
    return 0;
}

// The logs of op o after its body (potential cur): each declaration
// without 'when' always; for each 'when' parameter, the declarations of
// at most one of its values. Returns the end variable.
@total fn aa_events(o: u64, cur: u64) -> u64 {
    aa_zero(0);
    let j = 0;
    while j < n_nd && j < MAX_NODE fuel MAX_NODE {
        if aa_nd_for(j, 37, o) {
            aa_host = 1;
        }
        if aa_nd_for(j, 36, o) {
            aa_ev_tail(j);
            if aa_ewp == NIL {
                if aa_eeach == NIL {
                    aa_add(0, 3, 1);
                } else {
                    let pv = aa_newvar();
                    aa_zero(1);
                    aa_add(1, 3, 1);
                    aa_row(pv, 1);
                    aa_reg(aa_eeach, pv);
                }
            }
        }
        j = j + 1;
    }
    // 'when' groups: the first declaration of each parameter opens one
    j = 0;
    while j < n_nd && j < MAX_NODE fuel MAX_NODE {
        if aa_nd_for(j, 36, o) {
            aa_ev_tail(j);
            let wp = aa_ewp;
            if wp != NIL && aa_first_when(o, j, wp, NIL, NIL) {
                let jv = aa_newvar();
                // no declaration of this parameter fires
                aa_edge(cur, jv, 0);
                aa_when_group(o, j, wp, cur, jv);
                aa_zero(0);
                cur = jv;
            }
        }
        j = j + 1;
    }
    let ev = aa_newvar();
    aa_edge(cur, ev, 0);
    aa_zero(0);
    return ev;
}

// ---- solving (untrusted) and checking (trusted) ----

// The least solution, by Kleene iteration from 0 (every term is positive
// and the rows have no cycle, so it converges); 0 when it did not.
@total fn aa_solve() -> u64 {
    let n = aa_nv;
    if n > AA_MAXV {
        fail(K_LIMIT, 0);
    }
    let i = 0;
    while i < AA_MAXV5 fuel AA_MAXV5 {
        aa_val[i] = 0;
        i = i + 1;
    }
    let changed = 1;
    let pass = 0;
    while changed && pass < AA_PASSES fuel AA_PASSES {
        changed = 0;
        let r = aa_nrow;
        if r > AA_MAXROW {
            fail(K_LIMIT, 0);
        }
        while r > 0 fuel AA_MAXROW {
            r = r - 1;
            let h = aa_rh[r];
            let t0 = aa_rt0[r];
            let nt = aa_rnt[r];
            if h >= AA_MAXV || t0 >= AA_MAXT || nt > AA_MAXT - t0 {
                fail(K_LIMIT, 0);
            }
            let k = 0;
            while k < AA_NR fuel AA_NR {
                let sum = aa_rc[r * AA_NR + k];
                let q = 0;
                while q < nt && q < AA_MAXT fuel AA_MAXT {
                    let ti = t0 + q;
                    if ti >= AA_MAXT {
                        fail(K_LIMIT, 0);
                    }
                    let v = aa_tv[ti];
                    if v >= AA_MAXV {
                        fail(K_LIMIT, 0);
                    }
                    sum = aa_sat_add(sum, aa_val[v * AA_NR + k]);
                    q = q + 1;
                }
                if sum > aa_val[h * AA_NR + k] {
                    aa_val[h * AA_NR + k] = sum;
                    changed = 1;
                }
                k = k + 1;
            }
        }
        pass = pass + 1;
    }
    return changed == 0;
}

// 1 if every row holds at the solution, in exact arithmetic, with every
// value below AA_INF (the check that makes the bound sound).
@total fn aa_primal() -> u64 {
    let r = 0;
    while r < aa_nrow && r < AA_MAXROW fuel AA_MAXROW {
        let h = aa_rh[r];
        let t0 = aa_rt0[r];
        let nt = aa_rnt[r];
        if h >= AA_MAXV || t0 >= AA_MAXT || nt > AA_MAXT - t0 {
            return 0;
        }
        let k = 0;
        while k < AA_NR fuel AA_NR {
            let sum = aa_rc[r * AA_NR + k];
            let q = 0;
            while q < nt && q < AA_MAXT fuel AA_MAXT {
                let ti = t0 + q;
                if ti >= AA_MAXT {
                    return 0;
                }
                let v = aa_tv[ti];
                if v >= AA_MAXV {
                    return 0;
                }
                let x = aa_val[v * AA_NR + k];
                if x >= AA_INF || sum >= AA_INF {
                    return 0;
                }
                sum = sum + x;
                q = q + 1;
            }
            let hv = aa_val[h * AA_NR + k];
            if sum >= AA_INF || hv >= AA_INF || hv < sum {
                return 0;
            }
            k = k + 1;
        }
        r = r + 1;
    }
    return 1;
}

// Load resource k's rows into prover table 0 (each v_head - terms - c >=
// 0, then v >= 0 for every variable): their count.
fn aa_fm_rows(k: u64) -> u64 {
    if k >= AA_NR || aa_nv > AA_FMV {
        fail(K_LIMIT, 0);
    }
    let n = 0;
    let r = 0;
    while r < aa_nrow && r < AA_MAXROW fuel AA_MAXROW {
        let b = ln_prow(n);
        ln_ival(b, aa_rc[r * AA_NR + k], 1);
        let h = aa_rh[r];
        if h >= AA_FMV {
            fail(K_LIMIT, 0);
        }
        ln_ibump(b + 1 + h, 0);
        let t0 = aa_rt0[r];
        let nt = aa_rnt[r];
        let q = 0;
        while q < nt && q < AA_MAXT fuel AA_MAXT {
            let ti = t0 + q;
            if ti >= AA_MAXT {
                fail(K_LIMIT, 0);
            }
            let tv = aa_tv[ti];
            if tv >= AA_FMV {
                fail(K_LIMIT, 0);
            }
            ln_ibump(b + 1 + tv, 1);
            q = q + 1;
        }
        n = n + 1;
        r = r + 1;
    }
    let v = 0;
    while v < aa_nv && v < AA_FMV fuel AA_FMV {
        let b = ln_prow(n);
        ln_ibump(b + 1 + v, 0);
        n = n + 1;
        v = v + 1;
    }
    return n;
}

// 1 if Fourier-Motzkin proves from resource k's rows that var v >= m.
fn aa_fm_least(k: u64, v: u64, m: u64) -> u64 {
    if aa_nv > AA_FMV || aa_nrow + aa_nv + 2 >= MAX_ROWS {
        return 0;
    }
    if v >= AA_FMV {
        return 0;
    }
    let n = aa_fm_rows(k);
    let g = ln_prow(n);
    ln_ival(g, m, 1);
    ln_ibump(g + 1 + v, 0);
    let ok = prove_nonneg(n);
    p_over = 0;
    return ok;
}

// The certificate (aa_cert): for every resource, the entry and every
// size's P are the least any typing allows.
@total fn aa_certify() -> u64 {
    aa_cert = 0;
    if aa_nv > AA_FMV {
        return 0;
    }
    let k = 0;
    while k < AA_NR fuel AA_NR {
        if !aa_fm_least(k, 0, aa_val[k]) {
            return 0;
        }
        let i = 0;
        while i < aa_ns && i < AA_MAXS fuel AA_MAXS {
            let v = aa_sv[i];
            if v >= AA_MAXV {
                return 0;
            }
            if !aa_fm_least(k, v, aa_val[v * AA_NR + k]) {
                return 0;
            }
            i = i + 1;
        }
        k = k + 1;
    }
    aa_cert = 1;
    return 1;
}

// Infer op o's bound: aa_val[k] (the entry's) and aa_val[aa_sv[i] * 5 + k]
// per size; 0 when there is none (aa_err: 176 a limit, 178 a refused
// solution).
var aa_err: u64;
@total fn aa_infer(o: u64) -> u64 {
    aa_nrow = 0;
    aa_nt = 0;
    aa_nv = 0;
    aa_ns = 0;
    aa_nl = 0;
    aa_ng = 0;
    aa_over = 0;
    aa_loops = 0;
    aa_host = 0;
    aa_err = 0;
    aa_cert = 0;
    if o >= MAX_OPS {
        fail(K_LIMIT, 0);
    }
    let p0 = aa_newvar();
    let np = op_np[o];
    let p = 0;
    while p < np && p < MAX_PARAMS fuel MAX_PARAMS {
        let pk = op_p0[o] + p;
        if pk >= MAX_ALL_PARAMS {
            fail(K_LIMIT, 0);
        }
        if pa_role[pk] == 1 {
            aa_size(p, pa_s[pk], pa_e[pk], pa_alen[pk]);
        }
        p = p + 1;
    }
    let ex = aa_newvar();
    aa_zero(0);
    aa_gen(AA_LV, 0, o, op_body[o], p0, ex);
    aa_events(o, ex);
    // P_x >= the sum of x's loop potentials
    let i = 0;
    while i < aa_ns && i < AA_MAXS fuel AA_MAXS {
        let r = aa_row(aa_sv[i], AA_LV);
        let q = 0;
        while q < aa_nl && q < AA_MAXV fuel AA_MAXV {
            if aa_lt[q] == i {
                aa_term(r, aa_lv[q]);
            }
            q = q + 1;
        }
        i = i + 1;
    }
    aa_box();
    if aa_over {
        aa_err = 176;
        return 0;
    }
    if !aa_solve() || !aa_primal() {
        aa_err = 178;
        return 0;
    }
    aa_certify();
    // the bound as lin.tl forms
    let k = 0;
    while k < AA_NR fuel AA_NR {
        let f = AA_LB + k;
        ln_clear(f);
        ln_add_c(f, aa_val[k]);
        let j = 0;
        while j < aa_ns && j < AA_MAXS fuel AA_MAXS {
            let v = aa_sv[j];
            if v >= AA_MAXV {
                fail(K_LIMIT, 0);
            }
            ln_add_k(f, j, aa_val[v * AA_NR + k]);
            j = j + 1;
        }
        k = k + 1;
    }
    return 1;
}

// ---- printing ----

// "RES C + K * len(x) .." of lin.tl's form f for resource k (the form
// as a clause states it).
@total fn aa_put_form(f: u64, k: u64) -> u64 {
    if f >= LN_NF {
        fail(K_LIMIT, 0);
    }
    aa_s(k);
    put(' ');
    return ln_put(f, 1);
}

// The inferred bound for resource k.
@total fn aa_put_bound(k: u64) -> u64 {
    if k >= AA_NR {
        fail(K_LIMIT, 0);
    }
    aa_put_form(AA_LB + k, k);
    if k == 3 && aa_host {
        aa_s(30);
    }
    return 0;
}

// The same of the stated clause.
@total fn aa_put_stated(k: u64) -> u64 {
    if k >= AA_NR {
        fail(K_LIMIT, 0);
    }
    return aa_put_form(AA_LS + k, k);
}

// "PATH:LINE: error[cost]: ENNN op 'NAME':"
@total fn aa_err_head(path: u64, o: u64, line: u64, n: u64) -> u64 {
    if o >= MAX_OPS {
        fail(K_LIMIT, 0);
    }
    aa_path(path);
    put(':');
    put_num(line);
    aa_s(13);
    put_num(n);
    aa_s(5);
    put(96);
    put_src(op_s[o], op_e[o]);
    put(96);
    put(':');
    return 0;
}

@total fn aa_error_end() -> u64 {
    put('\n');
    aa_nerr = aa_sat_add(aa_nerr, 1);
    return 1;
}

// ---- the stated clause: cost (RES C [+ K * len(X)] .., ..) ----

// The clause's '(' for op o, or NIL: after the parameters' ')', at depth 0
// before the body's '{', 'cost' then '('. A 'facts { .. }' clause (tlc
// facts) before it is skipped whole.
@total fn aa_clause_tok(o: u64) -> u64 {
    let t = aa_op_tok(o);
    if t == NIL {
        return NIL;
    }
    let d = 0;
    let seen = 0;
    let bd = 0;
    t = t + 1;
    while t < AA_TOKS1 && t < n_tok fuel MAX_TOKS {
        let g = tk_tag[t];
        if bd > 0 && (g == T_LPAREN || g == T_RPAREN) {
            // parentheses inside a facts clause
        } else if g == T_LPAREN && d < MAX_TOKS {
            d = d + 1;
            seen = 1;
        } else if g == T_RPAREN && d > 0 {
            d = d - 1;
        } else if bd > 0 {
            // inside a facts { .. } clause
            if g == T_LBRACE && bd < MAX_TOKS {
                bd = bd + 1;
            } else if g == T_RBRACE {
                bd = bd - 1;
            } else if g == T_EOF {
                return NIL;
            }
        } else if d == 0 && seen && g == T_LBRACE && t > 0 && aa_tok_is(t - 1, 40) {
            bd = 1;
        } else if g == T_EOF || (d == 0 && seen && g == T_LBRACE) {
            return NIL;
        } else if d == 0 && seen && g == T_IDENT && tk_tag[t + 1] == T_LPAREN && src_is_cost(tk_s[t], tk_e[t]) {
            return t + 1;
        }
        t = t + 1;
    }
    return NIL;
}

// The token that holds byte offset off, else the next one, from token t0
// on (the clause's '('): lin.tl reports offsets, aara.tl's messages name
// tokens.
@total fn aa_off_tok(t0: u64, off: u64) -> u64 {
    let t = t0;
    while t < n_tok && t < AA_TOKS1 && tk_e[t] <= off fuel MAX_TOKS {
        t = t + 1;
    }
    if t >= MAX_TOKS {
        return MAX_TOKS - 1;
    }
    return t;
}

@total fn aa_off_line(t0: u64, off: u64) -> u64 {
    return tk_line[aa_off_tok(t0, off)];
}

// 1 if src[s..e] is string n of aa_txt.
@total fn aa_span_is(s: u64, e: u64, n: u64) -> u64 {
    aa_sat(n);
    let l = aa_sl;
    if e < s || e - s != l || l > 64 || s >= MAX_SRC {
        return 0;
    }
    let i = 0;
    while i < l fuel 64 {
        let a = s + i;
        let b = aa_so + i;
        if a >= MAX_SRC || b >= AA_TXT {
            return 0;
        }
        if src[a] != aa_txt[b] {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

@total fn aa_bad_clause(path: u64, o: u64, t: u64) -> u64 {
    let u = t;
    if u >= MAX_TOKS {
        u = MAX_TOKS - 1;
    }
    aa_err_head(path, o, tk_line[u], 170);
    aa_s(14);
    put_src(tk_s[u], tk_e[u]);
    put(39);
    return aa_error_end();
}

// Term ti of lin.tl's table into resource res's stated form: N, len(X) of
// one of the op's sizes, N * len(X) or len(X) * N, else an error
// printed (at its first problem in source order): 0, or 1 after it.
@total fn aa_clause_term(path: u64, o: u64, t0: u64, res: u64, ti: u64) -> u64 {
    if ti >= LN_MAXT || res >= AA_NR {
        fail(K_LIMIT, 0);
    }
    let na = ln_tna[ti];
    let ai = ti * LN_TA;
    // a second number or a second atom: not this clause's syntax
    let bad = ln_tn2[ti];
    if na > 1 && ln_ao[ai + 1] < bad {
        bad = ln_ao[ai + 1];
    }
    if na > 0 && ln_ao[ai] < bad {
        if !ln_al[ai] {
            return aa_bad_clause(path, o, aa_off_tok(t0, ln_ao[ai]));
        }
        let sz = aa_size_span(ln_as[ai], ln_ae[ai]);
        if sz >= AA_MAXS {
            aa_err_head(path, o, aa_off_line(t0, ln_ao[ai]), 172);
            aa_s(17);
            put_src(ln_as[ai], ln_ae[ai]);
            aa_s(18);
            return aa_error_end();
        }
    }
    if bad != LN_NIL {
        return aa_bad_clause(path, o, aa_off_tok(t0, bad));
    }
    if na == 0 {
        ln_add_c(AA_LS + res, ln_tc[ti]);
        return 0;
    }
    let sz = aa_size_span(ln_as[ai], ln_ae[ai]);
    if sz >= AA_MAXS {
        fail(K_LIMIT, 0);
    }
    ln_add_k(AA_LS + res, sz, ln_tc[ti]);
    return 0;
}

// Parse op o's clause at token t0 ('(') into aa_cs and the stated forms:
// lin.tl parses it, then each entry's resource and each term's len(X)
// resolve in order, and lin.tl's error, if any, comes after them: 0, or 1
// after printing the first error.
@total fn aa_parse_clause(path: u64, o: u64, t0: u64) -> u64 {
    let k = 0;
    while k < AA_NR fuel AA_NR {
        aa_cs[k] = 0;
        ln_clear(AA_LS + k);
        k = k + 1;
    }
    if t0 >= MAX_TOKS {
        fail(K_LIMIT, 0);
    }
    let r = ln_parse_clause(tk_s[t0], len);
    let q = 0;
    while q < ln_ne && q < LN_MAXE fuel LN_MAXE {
        let ws = ln_ews[q];
        let we = ln_ewe[q];
        let res = NIL;
        let j = 0;
        while j < AA_NR fuel AA_NR {
            if aa_span_is(ws, we, j) {
                res = j;
            }
            j = j + 1;
        }
        if res >= AA_NR {
            aa_err_head(path, o, aa_off_line(t0, ws), 171);
            aa_s(15);
            put_src(ws, we);
            aa_s(16);
            return aa_error_end();
        }
        if aa_cs[res] {
            aa_err_head(path, o, aa_off_line(t0, ws), 174);
            aa_s(24);
            aa_s(res);
            return aa_error_end();
        }
        aa_cs[res] = 1;
        let t = ln_et0[q];
        let nt = ln_ent[q];
        j = 0;
        while j < nt && j < LN_MAXT fuel LN_MAXT {
            if aa_clause_term(path, o, t0, res, t + j) {
                return 1;
            }
            j = j + 1;
        }
        q = q + 1;
    }
    if r != LN_OK {
        return aa_bad_clause(path, o, aa_off_tok(t0, ln_eoff));
    }
    return 0;
}

// 1 if Fourier-Motzkin proves stated >= inferred for resource k at every
// size in range (0 <= |x| <= N; a walk's 0 <= |v|): lin.tl's ln_ge.
fn aa_fm_clause(k: u64) -> u64 {
    if k >= AA_NR {
        fail(K_LIMIT, 0);
    }
    return ln_ge(AA_LS + k, AA_LB + k);
}

// The sizes where stated < inferred for resource k: each whose stated
// coefficient is below the inferred one at its bound (a walk's "large").
@total fn aa_witness(k: u64) -> u64 {
    if k >= AA_NR {
        fail(K_LIMIT, 0);
    }
    let first = 1;
    let i = 0;
    while i < aa_ns && i < AA_MAXS fuel AA_MAXS {
        if ln_k[(AA_LS + k) * LN_NS + i] < ln_k[(AA_LB + k) * LN_NS + i] {
            if first {
                aa_s(21);
            } else {
                aa_s(11);
            }
            first = 0;
            aa_s(9);
            put_src(aa_ss[i], aa_se[i]);
            aa_s(10);
            if aa_sn[i] < AA_INF {
                aa_s(22);
                put_num(aa_sn[i]);
            } else {
                aa_s(23);
            }
        }
        i = i + 1;
    }
    return 0;
}

// Report op o's failed inference (aa_err).
@total fn aa_report_fail(path: u64, o: u64) -> u64 {
    if o >= MAX_OPS {
        fail(K_LIMIT, 0);
    }
    aa_err_head(path, o, op_line[o], aa_err);
    if aa_err == 176 {
        aa_s(26);
    } else {
        aa_s(29);
    }
    return aa_error_end();
}

// Check op o's clause, if any, against the bound aa_infer left (ok 1):
// errors printed and counted; 1 if any.
@total fn aa_check_clause(path: u64, o: u64, ok: u64) -> u64 {
    let t = aa_clause_tok(o);
    if t == NIL {
        return 0;
    }
    if o >= MAX_OPS {
        fail(K_LIMIT, 0);
    }
    if aa_parse_clause(path, o, t) {
        return 1;
    }
    if !ok {
        return aa_report_fail(path, o);
    }
    let bad = 0;
    let k = 0;
    while k < AA_NR fuel AA_NR {
        if aa_cs[k] && k == 3 && aa_host {
            aa_err_head(path, o, op_line[o], 175);
            aa_s(25);
            bad = aa_error_end();
        } else if aa_cs[k] && !aa_fm_clause(k) {
            aa_err_head(path, o, op_line[o], 173);
            aa_s(19);
            aa_put_stated(k);
            aa_s(20);
            aa_put_bound(k);
            aa_witness(k);
            bad = aa_error_end();
        }
        k = k + 1;
    }
    return bad;
}

// ---- entry points ----

// tlc cost's line for op o after check.tl's: "PATH: op 'NAME': sload ..,
// sstore .., keccak .., log .. (worst path)"; then the clause's check and,
// for a loop-free op that check.tl finished (cmp), the cross-check of ops
// against its worst path (wr reads, ww writes).
@total fn aara_op_line(path: u64, o: u64, wr: u64, ww: u64, cmp: u64) -> u64 {
    if o >= MAX_OPS {
        fail(K_LIMIT, 0);
    }
    let ok = aa_infer(o);
    if ok {
        aa_path(path);
        aa_s(5);
        put(96);
        put_src(op_s[o], op_e[o]);
        put(96);
        aa_s(6);
        let k = 0;
        while k < 4 fuel 4 {
            if k > 0 {
                aa_s(11);
            }
            aa_put_bound(k);
            k = k + 1;
        }
        aa_s(7);
        let tot = aa_sat_add(wr, ww);
        if cmp && !aa_loops && aa_val[4] > tot {
            aa_s(31);
            put_num(tot);
        }
        if !aa_cert {
            aa_s(32);
            put_num(aa_nv);
            aa_s(33);
        }
        put('\n');
        if cmp && !aa_loops && aa_val[4] < tot {
            aa_err_head(path, o, op_line[o], 177);
            aa_s(27);
            put_num(aa_val[4]);
            put('<');
            put_num(tot);
            aa_s(28);
            aa_error_end();
        }
    }
    if aa_clause_tok(o) == NIL {
        if !ok {
            aa_report_fail(path, o);
        }
        return 0;
    }
    aa_check_clause(path, o, ok);
    return 0;
}

// tlc check: every op's stated clause; the number of errors.
@total fn aara_check(path: u64) -> u64 {
    aa_nerr = 0;
    let o = 0;
    while o < n_ops && o < MAX_OPS fuel MAX_OPS {
        if aa_clause_tok(o) != NIL {
            let ok = aa_infer(o);
            aa_check_clause(path, o, ok);
        }
        o = o + 1;
    }
    flush();
    return aa_nerr;
}
@halts("the compiler: a bad program or a full table stops it with its error code");
