// tl0c memory bounds (docs/ARCHITECTURE.md, "Memory bounds"): an upper
// bound on the memory a program's process holds, proven over the call
// graph, as a linear form in the program's declared inputs. tlc mem0
// prints it for every program with a main (mm_report); check0 and mem0
// check the budgets programs state (mm_check: 212, 213). build0 does not
// run this pass, so its ELFs do not change; check0's report prints nothing
// of it but those violations.
//
//     @mem_input("NAME") var g: u64;
//                 g holds an input that sizes memory (an environment or
//                 config value, a table capacity): the bound keeps it as
//                 a variable instead of its interval. With @range(N)
//                 beside it (every store proven to keep g <= N) the
//                 numeric bound reads g at N, else g has no bound there.
//     @mem_budget(N) fn f
//                 on main: the process's bound, its inputs at their @range,
//                 is at most N bytes; on another function: the bytes one
//                 call allocates (arena and mappings), its parameters at
//                 their bounds on entry. 212 when the bound is above N (at
//                 the largest site, followed into callees that are not
//                 @trusted), 213 when it has none (at a site without a
//                 proven size or count).
//
// The bound: the RW segment (data_size, every global, exact from the
// layout), the code (asm_len), the stack (MM_STACK: the 8 MiB default
// RLIMIT_STACK, trusted), the arena (arena_alloc's bump allocator over one
// mapping of T0_ARENA_SIZE: what is allocated from it, each rounded up to
// 8, and at most that size, since it traps past it), the anonymous and
// shared mappings (mmap(n), syscall6(9, ...) without a file, each rounded
// up to a page) and, beside it, the file mappings (page cache). main's
// loops are its run phase (mem0's "init" line is the rest and the once
// forms); a forked child's block, "X = F(...); if X == 0 { ... }" with F
// forking, is its own process (mm_cx), not the parent's.
//
// How a site counts. Per function, bottom-up over the call graph
// (sf_ord), the bytes one call allocates, as a linear form C + K_i *
// input_i + P_j * param_j (IC_NP parameters, as tl0c/cost.tl's forms;
// coefficients fixed point, MM_ONE): a site's size is its argument's form
// (literals, consts, @mem_input globals, parameters the body never
// assigns, locals with one "let x = E;" and no other assignment, globals
// with one assignment in the program, + * / << by consts, wadd and wmul),
// else the argument's proven upper bound (cost.tl ic_ahi, from safety.tl's
// real walk), else none. A site counts its size times the trips of every
// loop around it (cost.tl ic_trip, else the loop's fuel: exhausted fuel
// traps; a trip bound linear in a parameter, ic_ltp, where the numeric one
// is only a fuel of 2^32 or more), a call the callee's forms with its
// arguments' forms in place of its parameters. A block that ends in a
// return and holds no break or continue (mm_ereturn) runs at most once per
// call, and its path excludes the rest: the larger counts, not the sum. A
// call into a cycle that can reach an allocation has no bound. Allocation
// that runs once in the program counts once (the once forms): the region
// of an @once function (safety.tl's rule 73 proves it), the rest of a
// function inferred to be a first-use one (mm_infer_once), a first-use
// block "if G == 0 { G = <allocation> ... }" on a global G that nothing
// assigns but such blocks or @once regions, with fresh values, and a
// high-water block "if K > G { ...; G = K; }" whose G only ever takes
// constants of at least K (on an element of a global array: once per
// element).
//
// Trusted: syscall6 with a number that is no literal or const in a
// @trusted function (counted: trusted_sys), call2 targets (generated code,
// counted: call2), MAP_FIXED replacing pages already mapped, the kernel's
// own memory (page tables, sockets, pipes); fork (counted: forks): a child
// is its own process, whose copy-on-write pages count in it, and the
// process tree (mm_tree, at the end of this file) sums the parent and its
// children. An if with an else, a fallback chain and an attempt unmapped
// before its fallback count their larger path (mm_frame_open,
// mm_unmap_at). Pages a
// program touches inside a mapping are not seen: the mapping's size bounds
// them, unless the mapping carries @mem_fill (the resident bound, at the
// end of this file).

const MM_NI = 16;                // inputs a form names
const MM_V = 25;                 // a form: 0 constant, 1..16 inputs, 17..24 parameters
const MM_P0 = 17;
const MM_K = 3;                  // kinds: 0 arena, 1 anonymous mappings, 2 file mappings
const MM_FX = 4915200;           // SF_FN * MM_K * MM_V
const MM_W = 227;                // scratch forms
const MM_X = 4920875;            // MM_FX + MM_W * MM_V
const MM_LD = 64;                // nested loops in one function
const MM_STACK = 8388608;        // the main thread's stack: RLIMIT_STACK's default
const MM_TOP = 8;                // sites the report names
const MM_ONE = 65536;            // a coefficient's 1: coefficients are fixed point, 16 bits of fraction

var mm_x: [u64; MM_X];
// Per function: 0 not walked, 1 walking, 2 done; may reach an allocation;
// reached from main; the token + 1 of the site that left it unbounded.
var mm_st: [u8; SF_FN];
var mm_may: [u8; SF_FN];
// Per function, which kinds it may reach outside what runs once: 1 the
// arena, 2 a mapping (anonymous, shared or file).
var mm_mayk: [u8; SF_FN];
var mm_rm: [u8; SF_FN];
var mm_ub: [u64; SF_FN];
// Per function, why its first unbounded site has none: 1 the site's own
// size or count, 2 a call into a cycle, 3 a call to a function without a
// bound; mm_wk the last site's.
var mm_ubk: [u8; SF_FN];
// The same for the arena (whose bound is at most its mapping's size).
var mm_uba: [u64; SF_FN];
var mm_ubak: [u8; SF_FN];
var mm_wk: u64;
// Inputs: per symbol its slot (1..MM_NI); per slot its symbol and name
// token.
var mm_inp: [u8; SYM_CAP];
var mm_isym: [u64; 17];
var mm_iname: [u64; 17];
@capacity(MM_NI, fatal) var mm_ni: u64;
var mm_pin: u64;                 // pending @mem_input's name token + 1
// Per function symbol: @mem_budget + 1; pending.
var mm_bud: [u64; SYM_CAP];
var mm_pbud: u64;
// @mem_once("reason") (the escape: the function's body runs at most once
// in the process, which no rule proves): per function symbol 1; pending
// (the reason's token + 1); how many there are (the report's trusted_once).
var mm_once: [u8; SYM_CAP];
var mm_ponce: u64;
var mm_nonce: u64;
// @mem_grow("reason") (the escape from 215: the function's regrow blocks
// may grow by less than doubling): per function symbol 1; pending; count.
var mm_grow: [u8; SYM_CAP];
var mm_pgrow: u64;
var mm_ngrow: u64;
// The first once site without a bound, token + 1.
var mm_ub_once: u64;
// Per function: an inferred first-use region's first token (0: none);
// how many there are.
var mm_ios: [u64; SF_FN];
var mm_nio: u64;
// Per function: its largest site's bytes per call and token + 1.
var mm_bigv: [u64; SF_FN];
var mm_bigt: [u64; SF_FN];
// Per guard var: 1 every assignment is a first-use one, 2 not, 0 unknown.
var mm_gok: [u8; SYM_CAP];
// Loops open while walking a function: end token, numeric trips (+1 for
// the condition), a symbolic bound's parameter position + 1 (0 none), its
// rest + 1.
var mm_le: [u64; MM_LD];
var mm_ln: [u64; MM_LD];
var mm_lp: [u64; MM_LD];
var mm_lr: [u64; MM_LD];
@capacity(MM_LD, fatal) var mm_nl: u64;
// Forked children (a block "if X == 0 { ... }" after "X = F(...)" where F
// forks): per child its block's first and last token, the fork's line,
// the trips of the loops around the fork, its forms (scratch-like, in
// mm_cx) and the first token + 1 that left it unbounded; the child
// blocks of the function being walked.
const MM_NC = 64;
var mm_cb: [u64; MM_NC];
var mm_ce: [u64; MM_NC];
var mm_cn: [u64; MM_NC];
var mm_cu: [u64; MM_NC];
var mm_cf: [u64; MM_NC];         // the function holding the child block
@capacity(MM_NC, drop) var mm_nch: u64;
var mm_cx: [u64; 4800];          // MM_NC * MM_K * MM_V
var mm_forkf: [u8; SF_FN];       // 1: the body forks (syscall6 56, 57 or 58)
// The calls that count (outside @once regions, first-use blocks): per
// function its first entry and count in mm_ce2.
var mm_e2: [u64; SF_MAXE];
var mm_ef2: [u64; SF_FN];
var mm_en2: [u64; SF_FN];
@capacity(SF_MAXE, fatal) var mm_ne2: u64;
// Counters for the report.
var mm_nsite: u64;
var mm_ntsys: u64;
var mm_nc2: u64;
var mm_nfork: u64;
// Attribution (mode 1): per function its calls from main (numeric,
// saturating), and the largest sites.
var mm_mode: u64;
var mm_mul: [u64; SF_FN];
var mm_tt: [u64; MM_TOP];
var mm_tv: [u64; MM_TOP];
var mm_tk: [u64; MM_TOP];

var mm_txt: [u8; 416] = "mem bound \0 data \0 text \0 stack \0 arena \0 maps \0 files \0unbounded\0mem form \0 + \0 * \0mem site line \0 bytes \0 kind \0arena\0maps\0files\0 once \0 sites \0 trusted_sys \0 call2 \0 forks \0mem unbounded line \0 budget \0mem why line \0 fn \0 cycle\0mem init \0mem init form \0violation \0 line \0";

// ---- forms (in mm_x, at base indices) ----

@total fn mm_at(b: u64, k: u64) -> u64 {
    if b >= MM_X || k >= MM_V {
        fail_at(1, 0);
    }
    let i = b + k;
    if i >= MM_X {
        fail_at(1, 0);
    }
    return mm_x[i];
}

@total fn mm_put(b: u64, k: u64, v: u64) -> u64 {
    if b >= MM_X || k >= MM_V {
        fail_at(1, 0);
    }
    let i = b + k;
    if i >= MM_X {
        fail_at(1, 0);
    }
    let x = v;
    if x > SF_INF {
        x = SF_INF;
    }
    mm_x[i] = x;
    return 0;
}

@total fn mm_zero(b: u64) -> u64 {
    let k = 0;
    while k < MM_V fuel MM_V {
        mm_put(b, k, 0);
        k = k + 1;
    }
    return 0;
}

// d += m * s
@total fn mm_addk(d: u64, s: u64, m: u64) -> u64 {
    let k = 0;
    while k < MM_V fuel MM_V {
        let v = mm_at(s, k);
        if v != 0 {
            mm_put(d, k, sf_sadd(mm_at(d, k), sf_smul(v, m)));
        }
        k = k + 1;
    }
    return 0;
}

// ceil(a * c / 2^16), saturating: a fixed-point coefficient c times a
// byte count or coefficient a.
@total fn mm_fx(a: u64, c: u64) -> u64 {
    if a == 0 || c == 0 {
        return 0;
    }
    if a >= SF_INF || c >= SF_INF {
        return SF_INF;
    }
    let hi = sf_smul(c >> 16, a);
    let lo = sf_smul(c & 65535, a);
    if hi >= SF_INF || lo >= SF_INF {
        return SF_INF;
    }
    return sf_sadd(hi, (lo + 65535) >> 16);
}

// d += s * c / 2^16 (c fixed point), each slot rounded up.
@total fn mm_addfx(d: u64, s: u64, c: u64) -> u64 {
    let k = 0;
    while k < MM_V fuel MM_V {
        let v = mm_at(s, k);
        if v != 0 {
            mm_put(d, k, sf_sadd(mm_at(d, k), mm_fx(v, c)));
        }
        k = k + 1;
    }
    return 0;
}

// d += ceil(s / q), each slot (q >= 1).
@total fn mm_adddiv(d: u64, s: u64, q: u64) -> u64 {
    if q == 0 {
        fail_at(1, 0);
    }
    let k = 0;
    while k < MM_V fuel MM_V {
        let v = mm_at(s, k);
        if v != 0 {
            let x = SF_INF;
            if v < SF_INF {
                x = v / q;
                if v % q != 0 {
                    x = x + 1;
                }
            }
            mm_put(d, k, sf_sadd(mm_at(d, k), x));
        }
        k = k + 1;
    }
    return 0;
}

@total fn mm_copy(d: u64, s: u64) -> u64 {
    mm_zero(d);
    return mm_addk(d, s, 1);
}

// Whether form b names only its constant.
@total fn mm_isc(b: u64) -> u64 {
    let k = 1;
    while k < MM_V fuel MM_V {
        if mm_at(b, k) != 0 {
            return 0;
        }
        k = k + 1;
    }
    return 1;
}

// Whether form b has no bound.
@total fn mm_isinf(b: u64) -> u64 {
    let k = 0;
    while k < MM_V fuel MM_V {
        if mm_at(b, k) >= SF_INF {
            return 1;
        }
        k = k + 1;
    }
    return 0;
}

// Function f's form of kind k.
@total fn mm_fb(f: u64, k: u64) -> u64 {
    if f >= SF_FN || k >= MM_K {
        fail_at(1, 0);
    }
    return (f * MM_K + k) * MM_V;
}

// Scratch form w.
@total fn mm_wb(w: u64) -> u64 {
    if w >= MM_W {
        fail_at(1, 0);
    }
    return MM_FX + w * MM_V;
}

// Scratch forms: 0..2 the once forms, 3..5 the totals, 6..8 a site's
// sizes, 9 a contribution, 10..17 a call's arguments, 18.. expressions.
const MM_WO = 0;
const MM_WT = 3;
const MM_WS = 6;
const MM_WC = 9;
const MM_WA = 10;
const MM_WE = 18;
const MM_WX = 60;                // an early-return block's sites (per kind)
const MM_WP = 63;                // the function's forms where that block starts
const MM_WM = 66;                // the largest prefix + block over top-level blocks
const MM_WL = 69;                // the largest block among those inside loops
const MM_WR = 90;                // main's run phase: what its loops allocate
const MM_WI = 93;                // the init phase: the rest of main and the once forms

// Input slot k's @range + 1 (0: none).
@total fn mm_irange(k: u64) -> u64 {
    if k == 0 || k > MM_NI {
        return 0;
    }
    let s = mm_isym[k];
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    return sf_vrng[s];
}

// Parameter j's bound on entry to function f (cost.tl ic_peh), SF_INF
// when none or f is SF_NONE.
@total fn mm_ph(f: u64, j: u64) -> u64 {
    if f >= SF_FN || j >= IC_NP {
        return SF_INF;
    }
    let x = f * IC_NP + j;
    if x >= 524288 {
        fail_at(1, 0);
    }
    if ic_peh[x] < SF_INF {
        return ic_peh[x];
    }
    return SF_INF;
}

// Form b's value with every input at its @range (none: no bound) and
// parameter j at its entry bound in f.
@total fn mm_num(b: u64, f: u64) -> u64 {
    let v = mm_at(b, 0);
    let k = 1;
    while k < MM_V fuel MM_V {
        let c = mm_at(b, k);
        if c != 0 {
            let h = SF_INF;
            if k < MM_P0 {
                let r = mm_irange(k);
                if r != 0 {
                    h = r - 1;
                }
            } else {
                h = mm_ph(f, k - MM_P0);
            }
            v = sf_sadd(v, mm_fx(h, c));
        }
        k = k + 1;
    }
    return v;
}

// Form b with its parameters at their entry bounds in f.
@total fn mm_noparam(b: u64, f: u64) -> u64 {
    let k = MM_P0;
    while k < MM_V fuel MM_V {
        let c = mm_at(b, k);
        if c != 0 {
            let h = mm_ph(f, k - MM_P0);
            mm_put(b, 0, sf_sadd(mm_at(b, 0), mm_fx(h, c)));
            mm_put(b, k, 0);
        }
        k = k + 1;
    }
    return 0;
}

// ---- attributes (tl0c/safety.tl sf_attrs: mem_input, mem_budget) ----

fn mm_attr(w: u64) -> u64 {
    if eat_p(P_LP) == 0 {
        t0_fail(60);
    }
    if w == 2 {
        return mm_attr_fill();
    }
    if w == 0 || w == 5 || w == 4 {
        if sf_tk(tp) != TK_STR {
            t0_fail(60);
        }
        let tq = tp;
        if tq >= MAX_TOK - 1 {
            fail_at(1, 0);
        }
        if w == 0 {
            mm_pin = tq + 1;
        } else if w == 5 {
            mm_ponce = tq + 1;
        } else {
            mm_pgrow = tq + 1;
        }
        tp = tq + 1;
    } else {
        let v = ce_value(ce_expr(1));
        if v >= T0_U64_MAX {
            t0_fail(60);
        }
        mm_pbud = v + 1;
    }
    want_p(P_RP);
    return 0;
}

@total fn mm_pending_var() -> u64 {
    return mm_pin != 0 || mm_pfg != 0;
}

@total fn mm_pending_fn() -> u64 {
    return mm_pbud != 0 || mm_ponce != 0 || mm_pgrow != 0;
}

@total fn mm_attr_var(name: u64) -> u64 {
    if name >= SYM_CAP {
        fail_at(1, 0);
    }
    if mm_pin != 0 {
        if mm_ni >= MM_NI {
            t0_fail(60);
        }
        let k = mm_ni + 1;
        mm_isym[k] = name;
        mm_iname[k] = mm_pin - 1;
        mm_inp[name] = k & 255;
        mm_ni = k;
    }
    mm_pin = 0;
    mm_res_attr(name);
    return 0;
}

@total fn mm_attr_fn(name: u64) -> u64 {
    if name >= SYM_CAP {
        fail_at(1, 0);
    }
    mm_bud[name] = mm_pbud;
    mm_pbud = 0;
    if mm_ponce != 0 {
        mm_once[name] = 1;
        mm_nonce = sf_sadd(mm_nonce, 1);
    }
    mm_ponce = 0;
    if mm_pgrow != 0 {
        mm_grow[name] = 1;
        mm_ngrow = sf_sadd(mm_ngrow, 1);
    }
    mm_pgrow = 0;
    return 0;
}

// ---- expressions as forms ----

// The last top-level token op of [s, e) (outside parentheses and
// brackets), or SF_NONE.
fn mm_lastop(s: u64, e: u64, op: u64) -> u64 {
    let j = s;
    let at = SF_NONE;
    if e > MAX_TOK {
        fail_at(1, 0);
    }
    let steps = 0;
    while steps < MAX_TOK && j < e fuel MAX_TOK {
        steps = steps + 1;
        if sf_isp(j, P_LP) || sf_isp(j, P_LS) {
            let m = sf_match(j);
            if m <= j {
                return SF_NONE;
            }
            j = m;
        } else if sf_isp(j, op) {
            at = j;
        }
        j = j + 1;
    }
    return at;
}

// Whether [s, e) has a top-level token other than names, numbers,
// parenthesized or bracketed parts and + * <<.
fn mm_otherop(s: u64, e: u64) -> u64 {
    let j = s;
    if e > MAX_TOK {
        fail_at(1, 0);
    }
    let steps = 0;
    while steps < MAX_TOK && j < e fuel MAX_TOK {
        steps = steps + 1;
        if sf_isp(j, P_LP) || sf_isp(j, P_LS) {
            let m = sf_match(j);
            if m <= j {
                return 1;
            }
            j = m;
        } else if !(sf_tk(j) == TK_IDENT || sf_tk(j) == TK_NUM || sf_isp(j, P_PLUS) || sf_isp(j, P_STAR) || sf_isp(j, P_SLASH) || sf_isp(j, P_SHL)) {
            return 1;
        }
        j = j + 1;
    }
    return 0;
}

// Local s's one declaration "let s = E;" in function f: E's first token,
// when nothing else assigns s or declares it; else SF_NONE.
fn mm_letdef(f: u64, s: u64) -> u64 {
    if f >= SF_FN {
        fail_at(1, 0);
    }
    let t = sf_bs[f];
    let e = sf_be[f];
    if t == 0 || e >= MAX_TOK - 2 {
        return SF_NONE;
    }
    let at = SF_NONE;
    while t < e fuel MAX_TOK {
        if sf_tk(t) == TK_IDENT && sf_tv(t) == s && !sf_isp(t - 1, P_DOT) {
            if sf_iskw(t - 1, S_LET) {
                if at != SF_NONE || !sf_isp(t + 1, P_EQ) {
                    return SF_NONE;
                }
                at = t + 2;
            } else if sf_isp(t + 1, P_EQ) || sf_isp(t + 1, P_COLON) {
                return SF_NONE;
            }
        }
        t = t + 1;
    }
    return at;
}

// Whether function f declares a local named v (let v, or v: in its
// parameter list).
fn mm_haslet(f: u64, v: u64) -> u64 {
    if f >= SF_FN {
        fail_at(1, 0);
    }
    if ic_lin_pidx(ic_lin_ft(f), v) != SF_NONE {
        return 1;
    }
    let t = sf_bs[f];
    let e = sf_be[f];
    if t == 0 || e >= MAX_TOK - 1 {
        return 1;
    }
    while t < e fuel MAX_TOK {
        if sf_tk(t) == TK_IDENT && sf_tv(t) == v && sf_iskw(t - 1, S_LET) {
            return 1;
        }
        t = t + 1;
    }
    return 0;
}

// Per global symbol: its one assignment's right side, token + 1 (SF_NONE:
// more than one, or a function that shadows it), and that function.
var mm_gsa: [u64; SYM_CAP];
var mm_gsf: [u64; SYM_CAP];
fn mm_gsa_scan() -> u64 {
    let i = 0;
    while i < n_fl && i < SF_FN fuel SF_FN {
        let t = sf_bs[i];
        let e = sf_be[i];
        if t != 0 && e <= MAX_TOK - 2 {
            while t < e fuel MAX_TOK {
                if t > 0 && sf_tk(t) == TK_IDENT && !sf_isp(t - 1, P_DOT) {
                    let v = sf_tv(t);
                    if v >= SYM_CAP {
                        fail_at(1, 0);
                    }
                    if gv_def[v] != 0 && (sf_iskw(t - 1, S_LET) || sf_isp(t + 1, P_COLON)) {
                        mm_gsa[v] = SF_NONE;
                    } else if gv_def[v] != 0 && sf_isp(t + 1, P_EQ) {
                        if mm_gsa[v] == 0 && !mm_haslet(i, v) {
                            mm_gsa[v] = t + 3;
                            mm_gsf[v] = i;
                        } else {
                            mm_gsa[v] = SF_NONE;
                        }
                    } else if gv_def[v] != 0 && sf_isp(t + 1, P_LS) {
                        // an element store: not a scalar's one assignment
                        let m = sf_match(t + 1);
                        if m < MAX_TOK - 1 && sf_isp(m + 1, P_EQ) {
                            mm_gsa[v] = SF_NONE;
                        }
                    }
                }
                t = t + 1;
            }
        }
        i = i + 1;
    }
    return 0;
}

// The ";" ending the statement whose expression starts at s, or SF_NONE.
fn mm_stmt_end(s: u64) -> u64 {
    let j = s;
    let steps = 0;
    while steps < MAX_TOK && j < MAX_TOK - 1 fuel MAX_TOK {
        steps = steps + 1;
        if sf_isp(j, P_LP) || sf_isp(j, P_LS) {
            let m = sf_match(j);
            if m <= j {
                return SF_NONE;
            }
            j = m;
        } else if sf_isp(j, P_SEMI) {
            return j;
        } else if sf_isp(j, P_LB) || sf_isp(j, P_RB) {
            return SF_NONE;
        }
        j = j + 1;
    }
    return SF_NONE;
}

// The trips of the loops of f around token t: each loop's fuel, or its
// trip bound (cost.tl ic_trip) when smaller, plus one, multiplied.
fn mm_tripsat(f: u64, t: u64) -> u64 {
    if f >= SF_FN || t >= MAX_TOK {
        return SF_INF;
    }
    let j = sf_bs[f];
    let e = sf_be[f];
    if e > MAX_TOK - 2 {
        return SF_INF;
    }
    let n = 1;
    while j < t && j < e fuel MAX_TOK {
        if sf_iskw(j, S_WHILE) {
            let lb = mm_body(j, e);
            if lb != SF_NONE && lb < t && sf_match(lb) > t {
                let x = mm_fuel(f, j, lb);
                let it = ic_trip[j + 1];
                if it != 0 && it < IC_UNB && it - 1 < x {
                    x = it - 1;
                }
                n = sf_smul(n, sf_sadd(x, 1));
            }
        }
        j = j + 1;
    }
    return n;
}

// A counter: local v of f whose one declaration is "let v = K;" and whose
// every other assignment is "v = v + K;" or "v = wadd(v, K);" (K a literal
// or const): v is at most its K plus each increment's K times the trips of
// the loops around it (mm_tripsat). Its bound, or SF_INF.
fn mm_accum(f: u64, v: u64) -> u64 {
    if f >= SF_FN {
        fail_at(1, 0);
    }
    let t = sf_bs[f];
    let e = sf_be[f];
    if t == 0 || e > MAX_TOK - 8 {
        return SF_INF;
    }
    let tot = 0;
    let nlet = 0;
    while t < e fuel MAX_TOK {
        if t > 0 && sf_tk(t) == TK_IDENT && sf_tv(t) == v && !sf_isp(t - 1, P_DOT) {
            if sf_isp(t + 1, P_COLON) || sf_isp(t + 1, P_LS) {
                return SF_INF;
            }
            if sf_iskw(t - 1, S_LET) {
                if !sf_isp(t + 1, P_EQ) || !sf_isp(t + 3, P_SEMI) {
                    return SF_INF;
                }
                let k0 = mm_kval(t + 2);
                if k0 == SF_NONE {
                    return SF_INF;
                }
                tot = sf_sadd(tot, k0);
                nlet = sf_sadd(nlet, 1);
            } else if sf_isp(t + 1, P_EQ) {
                let r = t + 2;
                let k = SF_NONE;
                if sf_tk(r) == TK_IDENT && sf_tv(r) == v && sf_isp(r + 1, P_PLUS) && sf_isp(r + 3, P_SEMI) {
                    k = mm_kval(r + 2);
                } else if sf_tk(r) == TK_IDENT && sf_tv(r) == S_WADD && sf_isp(r + 1, P_LP) && sf_tk(r + 2) == TK_IDENT && sf_tv(r + 2) == v && sf_isp(r + 3, P_COMMA) && sf_isp(r + 5, P_RP) && sf_isp(r + 6, P_SEMI) {
                    k = mm_kval(r + 4);
                }
                if k == SF_NONE {
                    return SF_INF;
                }
                tot = sf_sadd(tot, sf_smul(k, mm_tripsat(f, t)));
            }
        }
        t = t + 1;
    }
    if nlet != 1 {
        return SF_INF;
    }
    return tot;
}

// Expression [s, e) of function f as a linear form in scratch form w
// (dep: the depth left; w + 1 and w + 2 its operands'): 1 when it is
// one, 0 otherwise.
@rec(8) fn mm_lin(dep: u64, np: u64, f: u64, s: u64, e: u64, w: u64) -> u64 {
    if dep == 0 || s >= e || e > MAX_TOK || w >= MM_W - 2 {
        return 0;
    }
    let b = mm_wb(w);
    mm_zero(b);
    if mm_otherop(s, e) {
        return 0;
    }
    // C's precedence: << below +, + below * and /; each left-associative,
    // so the last top-level operator of the lowest level splits
    let o = mm_lastop(s, e, P_SHL);
    if o == SF_NONE {
        o = mm_lastop(s, e, P_PLUS);
    }
    if o == SF_NONE {
        o = mm_lastop(s, e, P_STAR);
        let q = mm_lastop(s, e, P_SLASH);
        if q != SF_NONE && (o == SF_NONE || q > o) {
            o = q;
        }
    }
    if o != SF_NONE {
        if o >= MAX_TOK || o <= s || o + 1 >= e {
            return 0;
        }
        if mm_lin(dep - 1, np, f, s, o, w + 1) == 0 {
            return 0;
        }
        if w + 2 >= MM_W - 2 || mm_lin(dep - 1, np, f, o + 1, e, w + 2) == 0 {
            return 0;
        }
        let a = mm_wb(w + 1);
        let c = mm_wb(w + 2);
        if sf_isp(o, P_PLUS) {
            mm_addk(b, a, 1);
            mm_addk(b, c, 1);
            return 1;
        }
        if sf_isp(o, P_SHL) {
            let sv = mm_at(c, 0);
            if !mm_isc(c) || sv >= 62 {
                return 0;
            }
            mm_addk(b, a, 1 << sv);
            return 1;
        }
        if sf_isp(o, P_SLASH) {
            let dv = mm_at(c, 0);
            if !mm_isc(c) || dv == 0 {
                return 0;
            }
            mm_adddiv(b, a, dv);
            return 1;
        }
        // a product: one side a constant (a byte count, the other side's
        // coefficients times it)
        if mm_isc(c) {
            mm_addk(b, a, mm_at(c, 0));
            return 1;
        }
        if mm_isc(a) {
            mm_addk(b, c, mm_at(a, 0));
            return 1;
        }
        return 0;
    }
    if sf_isp(s, P_LP) {
        if sf_match(s) + 1 != e || s + 1 >= e - 1 {
            return 0;
        }
        if mm_lin(dep - 1, np, f, s + 1, e - 1, w + 1) == 0 {
            return 0;
        }
        mm_addk(b, mm_wb(w + 1), 1);
        return 1;
    }
    if sf_tk(s) == TK_NUM && s + 1 == e {
        mm_put(b, 0, sf_tv(s));
        return 1;
    }
    if sf_tk(s) != TK_IDENT {
        return 0;
    }
    let v = sf_tv(s);
    if v >= SYM_CAP {
        fail_at(1, 0);
    }
    if s + 1 == e {
        if f >= SF_FN {
            fail_at(1, 0);
        }
        sf_gi = f;
        if sf_const_at(v, s) {
            mm_put(b, 0, cn_val[v]);
            return 1;
        }
        let pj = ic_lin_pidx(ic_lin_ft(f), v);
        if pj < IC_NP {
            let j = ic_lin_fixed(f, v);
            if np == 0 && j < IC_NP {
                mm_put(b, MM_P0 + j, MM_ONE);
                return 1;
            }
            return 0;
        }
        if pj != SF_NONE {
            return 0;
        }
        let d = mm_letdef(f, v);
        if d != SF_NONE {
            let de = mm_stmt_end(d);
            if de == SF_NONE || de <= d {
                return 0;
            }
            if mm_lin(dep - 1, np, f, d, de, w + 1) == 0 {
                return 0;
            }
            mm_addk(b, mm_wb(w + 1), 1);
            return 1;
        }
        if mm_haslet(f, v) {
            let ac = mm_accum(f, v);
            if ac < SF_INF {
                mm_put(b, 0, ac);
                return 1;
            }
            // a local with several assignments "let v = E;" and "v = E;"
            // (no other declaration, no element store): it holds one of
            // their values, so at most the largest of their forms, slot
            // by slot (a form of v itself has none: the depth runs out)
            if dep < 3 || w + 3 >= MM_W - 2 || f >= SF_FN {
                return 0;
            }
            let r = mm_wb(w + 1);
            mm_zero(r);
            let any = 0;
            let j = sf_bs[f];
            let je = sf_be[f];
            if j == 0 || je > MAX_TOK - 3 {
                return 0;
            }
            while j < je fuel MAX_TOK {
                if sf_tk(j) == TK_IDENT && sf_tv(j) == v && !sf_isp(j - 1, P_DOT) {
                    if sf_isp(j + 1, P_COLON) || sf_isp(j + 1, P_LS) {
                        return 0;
                    }
                    if sf_isp(j + 1, P_EQ) {
                        let de = mm_stmt_end(j + 2);
                        if de == SF_NONE || de <= j + 2 {
                            return 0;
                        }
                        if mm_lin(dep - 1, np, f, j + 2, de, w + 2) == 0 {
                            return 0;
                        }
                        mm_maxin(r, mm_wb(w + 2));
                        any = 1;
                    } else if sf_iskw(j - 1, S_LET) {
                        return 0;
                    }
                }
                j = j + 1;
            }
            if any == 0 {
                return 0;
            }
            mm_addk(b, r, 1);
            return 1;
        }
        if gv_def[v] == 0 {
            return 0;
        }
        let k = mm_inp[v];
        if k != 0 {
            mm_put(b, k, MM_ONE);
            return 1;
        }
        // a global with one assignment in the program, "G = E;", in a
        // function with no parameter or local of its name: E there (its
        // parameters unknown), or 0 before it
        let ga = mm_gsa[v];
        if ga != 0 && ga != SF_NONE && ga <= MAX_TOK {
            let gf = mm_gsf[v];
            let de = mm_stmt_end(ga - 1);
            if gf >= SF_FN || de == SF_NONE || de <= ga - 1 {
                return 0;
            }
            if mm_lin(dep - 1, 1, gf, ga - 1, de, w + 1) == 0 {
                return 0;
            }
            mm_addk(b, mm_wb(w + 1), 1);
            return 1;
        }
        return 0;
    }
    // wadd(a, b) and wmul(a, b): a bound of the true sum or product bounds
    // the wrapped one.
    if e < 4 || s >= e - 3 {
        return 0;
    }
    if (v == S_WADD || v == S_WMUL) && sf_isp(s + 1, P_LP) && sf_match(s + 1) + 1 == e {
        let c = mm_lastop(s + 2, e - 1, P_COMMA);
        if c == SF_NONE || c <= s + 2 || c + 1 >= e - 1 {
            return 0;
        }
        if mm_lin(dep - 1, np, f, s + 2, c, w + 1) == 0 {
            return 0;
        }
        if w + 2 >= MM_W - 2 || mm_lin(dep - 1, np, f, c + 1, e - 1, w + 2) == 0 {
            return 0;
        }
        let a = mm_wb(w + 1);
        let c2 = mm_wb(w + 2);
        if v == S_WADD {
            mm_addk(b, a, 1);
            mm_addk(b, c2, 1);
            return 1;
        }
        if mm_isc(c2) {
            mm_addk(b, a, mm_at(c2, 0));
            return 1;
        }
        if mm_isc(a) {
            mm_addk(b, c2, mm_at(a, 0));
            return 1;
        }
    }
    // a call of a function whose every return's value is a linear form in
    // its parameters: the largest of them, slot by slot (all terms are
    // nonnegative), its parameters replaced by the arguments' forms (or
    // their proven upper bounds)
    if sf_user(v) && sf_isp(s + 1, P_LP) && sf_match(s + 1) + 1 == e && dep > 2 && w + 3 < MM_W - 2 {
        let g = sf_fn_of(v);
        if g >= SF_FN {
            fail_at(1, 0);
        }
        let gb = sf_bs[g];
        let ge = sf_be[g];
        if gb == 0 || ge > MAX_TOK - 2 || ge <= gb || ge - gb > 4096 {
            return 0;
        }
        let r = mm_wb(w + 1);
        mm_zero(r);
        let any = 0;
        let j = gb;
        let steps = 0;
        while steps < MAX_TOK && j < ge fuel MAX_TOK {
            steps = steps + 1;
            if sf_iskw(j, S_RETURN) {
                let re = mm_stmt_end(j + 1);
                if re == SF_NONE || re <= j + 1 || re > ge {
                    return 0;
                }
                if mm_lin(dep - 1, 0, g, j + 1, re, w + 2) == 0 {
                    return 0;
                }
                mm_maxin(r, mm_wb(w + 2));
                any = 1;
                j = re;
            }
            j = j + 1;
        }
        if any == 0 {
            return 0;
        }
        let k = 0;
        while k < MM_P0 fuel MM_P0 {
            mm_put(b, k, mm_at(r, k));
            k = k + 1;
        }
        let jj = 0;
        while jj < IC_NP fuel IC_NP {
            let c = mm_at(r, MM_P0 + jj);
            if c != 0 {
                let as = mm_argtok(s + 1, jj);
                if as == SF_NONE || as >= MAX_TOK {
                    return 0;
                }
                let ae = mm_ae;
                let x = mm_wb(w + 2);
                if mm_lin(dep - 1, np, f, as, ae, w + 2) == 0 {
                    let h = ic_ahi[as];
                    if h == 0 || h >= IC_UNB {
                        return 0;
                    }
                    mm_zero(x);
                    mm_put(x, 0, h - 1);
                }
                mm_addfx(b, x, c);
            }
            jj = jj + 1;
        }
        return 1;
    }
    return 0;
}

// Argument [s, e) of a call in f as a form in scratch w: its linear form
// (its constant at most the proven upper bound), else that bound, else
// none.
fn mm_arg(f: u64, s: u64, e: u64, w: u64) -> u64 {
    if s >= MAX_TOK {
        fail_at(1, 0);
    }
    let b = mm_wb(w);
    let ok = mm_lin(8, 0, f, s, e, w);
    let h = SF_INF;
    let a = ic_ahi[s];
    if a != 0 && a < IC_UNB {
        h = a - 1;
    }
    if ok == 0 {
        mm_zero(b);
        mm_put(b, 0, h);
        return 0;
    }
    if mm_isc(b) && h < mm_at(b, 0) {
        mm_put(b, 0, h);
    }
    return 1;
}

// The k-th argument of the call whose "(" is at lp: its first token
// (SF_NONE: no such argument); mm_ae its end.
var mm_ae: u64;
fn mm_argtok(lp: u64, k: u64) -> u64 {
    let e = sf_match(lp);
    if e <= lp || e > MAX_TOK {
        return SF_NONE;
    }
    let j = lp + 1;
    let n = 0;
    let s = j;
    let steps = 0;
    while steps < MAX_TOK && j <= e fuel MAX_TOK {
        steps = steps + 1;
        if j < e && (sf_isp(j, P_LP) || sf_isp(j, P_LS)) {
            let m = sf_match(j);
            if m <= j || m >= e {
                return SF_NONE;
            }
            j = m;
        } else if j == e || sf_isp(j, P_COMMA) {
            if n == k {
                if j <= s {
                    return SF_NONE;
                }
                mm_ae = j;
                return s;
            }
            if n >= MAX_TOK {
                return SF_NONE;
            }
            n = n + 1;
            s = j + 1;
        }
        j = j + 1;
    }
    return SF_NONE;
}

// The value of the k-th argument of the call at lp when it is a literal,
// an unshadowed const or wsub(0, 1); with bits, of an "a | b | ..." the
// bits its literals and consts set (names add bits we do not know). Else
// SF_NONE.
fn mm_argc(f: u64, lp: u64, k: u64, bits: u64) -> u64 {
    let s = mm_argtok(lp, k);
    if s == SF_NONE {
        return SF_NONE;
    }
    let e = mm_ae;
    if e > MAX_TOK - 6 || s >= e {
        return SF_NONE;
    }
    if sf_tk(s) == TK_IDENT && sf_tv(s) == S_WSUB && s + 6 == e && sf_tk(s + 2) == TK_NUM && sf_tv(s + 2) == 0 && sf_tk(s + 4) == TK_NUM && sf_tv(s + 4) == 1 {
        return T0_U64_MAX;
    }
    let v = 0;
    let any = 0;
    let j = s;
    if f >= SF_FN {
        fail_at(1, 0);
    }
    sf_gi = f;
    while j < e fuel MAX_TOK {
        if sf_tk(j) == TK_NUM {
            v = v | sf_tv(j);
            any = 1;
        } else if sf_tk(j) == TK_IDENT && !sf_isp(j + 1, P_LP) && sf_const_at(sf_tv(j), j) {
            let c = sf_tv(j);
            if c >= SYM_CAP {
                fail_at(1, 0);
            }
            v = v | cn_val[c];
            any = 1;
        } else if !(bits && ((sf_tk(j) == TK_IDENT && !sf_isp(j + 1, P_LP)) || sf_isp(j, P_PIPE))) {
            return SF_NONE;
        }
        j = j + 1;
    }
    if any == 0 {
        return SF_NONE;
    }
    if !bits && s + 1 != e {
        return SF_NONE;
    }
    return v;
}

// Whether the k-th argument of the call at lp is -1 written as a literal,
// a const or wsub(0, 1) (mm_argc's SF_NONE is the same number).
fn mm_neg1(f: u64, lp: u64, k: u64) -> u64 {
    let s = mm_argtok(lp, k);
    if s == SF_NONE {
        return 0;
    }
    let e = mm_ae;
    if e > MAX_TOK - 6 || s >= e {
        return 0;
    }
    if sf_tk(s) == TK_IDENT && sf_tv(s) == S_WSUB && s + 6 == e && sf_tk(s + 2) == TK_NUM && sf_tv(s + 2) == 0 && sf_tk(s + 4) == TK_NUM && sf_tv(s + 4) == 1 {
        return 1;
    }
    if s + 1 != e {
        return 0;
    }
    if sf_tk(s) == TK_NUM {
        return sf_tv(s) == T0_U64_MAX;
    }
    if f >= SF_FN {
        fail_at(1, 0);
    }
    sf_gi = f;
    let c = sf_tv(s);
    if sf_tk(s) == TK_IDENT && c < SYM_CAP && sf_const_at(c, s) {
        return cn_val[c] == T0_U64_MAX;
    }
    return 0;
}

// ---- the walk ----

// Whether the intrinsic call at t in f can allocate (arena_alloc, mmap,
// syscall6 mmap without MAP_FIXED, brk, mremap, or a number that is no
// literal or const outside a @trusted function); 2 when it forks.
fn mm_isalloc(f: u64, t: u64) -> u64 {
    if t >= MAX_TOK - 1 {
        fail_at(1, 0);
    }
    let n = sf_tv(t);
    if n == S_ARENA || n == S_MMAP {
        return 1;
    }
    if n != S_SYSCALL6 {
        return 0;
    }
    let nr = mm_argc(f, t + 1, 0, 0);
    if nr == SF_NONE {
        let fs = sf_fs(f);
        if (sf_attr[fs] & SF_A_TRUSTED) != 0 || sf_trs[fs] != 0 {
            return 0;
        }
        return 1;
    }
    if nr == 56 || nr == 57 || nr == 58 {
        return 2;
    }
    if nr == 12 || nr == 25 {
        return 1;
    }
    if nr == 9 {
        let fl = mm_argc(f, t + 1, 4, 1);
        if fl != SF_NONE && (fl & 16) != 0 {
            return 0;
        }
        return 1;
    }
    return 0;
}

// The child block after a fork call at t in f ("X = F(...)" or "let X =
// F(...)", then "if X == 0 {" before X is assigned again): its "{", or
// SF_NONE; mm_che its last token. Or the parent's block "if X != 0 {
// ... return ...; }" at the fork's depth (no break or continue in it):
// the child is the rest of the block holding the fork, from the token
// after that block to the "}" that closes it (node_follow.tl par_fork).
var mm_che: u64;
fn mm_child_at(f: u64, t: u64) -> u64 {
    if f >= SF_FN || t < 3 || t >= MAX_TOK - 1 {
        return SF_NONE;
    }
    let n = sf_tv(t);
    let fk = 0;
    if n == S_SYSCALL6 {
        fk = mm_isalloc(f, t) == 2;
    } else if sf_user(n) {
        let g = sf_fn_of(n);
        if g >= SF_FN {
            fail_at(1, 0);
        }
        fk = mm_forkf[g];
    }
    if fk == 0 || !sf_isp(t - 1, P_EQ) || sf_tk(t - 2) != TK_IDENT {
        return SF_NONE;
    }
    let x = sf_tv(t - 2);
    let j = sf_match(t + 1);
    let e = sf_be[f];
    if e > MAX_TOK - 5 || j >= e {
        return SF_NONE;
    }
    let d = 0;
    let left = 0;
    while j < e fuel MAX_TOK {
        if sf_tk(j) == TK_IDENT && sf_tv(j) == x && sf_isp(j + 1, P_EQ) {
            return SF_NONE;
        }
        if sf_iskw(j, S_IF) && sf_tk(j + 1) == TK_IDENT && sf_tv(j + 1) == x && sf_isp(j + 2, P_EQEQ) && sf_tk(j + 3) == TK_NUM && sf_tv(j + 3) == 0 && sf_isp(j + 4, P_LB) {
            mm_che = sf_match(j + 4);
            return j + 4;
        }
        if d == 0 && left == 0 && sf_iskw(j, S_IF) && sf_tk(j + 1) == TK_IDENT && sf_tv(j + 1) == x && sf_isp(j + 2, P_NE) && sf_tk(j + 3) == TK_NUM && sf_tv(j + 3) == 0 && sf_isp(j + 4, P_LB) && mm_ereturn(j + 4) {
            let s = sf_match(j + 4) + 1;
            let k = s;
            let kd = 0;
            while k <= e && k < MAX_TOK fuel MAX_TOK {
                if sf_isp(k, P_LB) {
                    kd = sf_sadd(kd, 1);
                } else if sf_isp(k, P_RB) {
                    if kd == 0 {
                        if k <= s || sf_iskw(s, S_ELSE) {
                            return SF_NONE;
                        }
                        mm_che = k;
                        return s;
                    }
                    kd = kd - 1;
                }
                k = k + 1;
            }
            return SF_NONE;
        }
        if sf_isp(j, P_LB) {
            d = sf_sadd(d, 1);
        } else if sf_isp(j, P_RB) {
            if d == 0 {
                left = 1;
            } else {
                d = d - 1;
            }
        }
        j = j + 1;
    }
    return SF_NONE;
}

// The fuel of the loop whose "while" is at t (its body's "{" at lb), or
// SF_INF when it is no literal or const.
fn mm_fuel(f: u64, t: u64, lb: u64) -> u64 {
    let j = t + 1;
    if lb > MAX_TOK - 2 {
        fail_at(1, 0);
    }
    let steps = 0;
    while steps < MAX_TOK && j < lb fuel MAX_TOK {
        steps = steps + 1;
        if sf_isp(j, P_LP) || sf_isp(j, P_LS) {
            let m = sf_match(j);
            if m <= j {
                return SF_INF;
            }
            j = m;
        } else if sf_iskw(j, S_FUEL) {
            if j + 2 != lb {
                return SF_INF;
            }
            if sf_tk(j + 1) == TK_NUM {
                return sf_tv(j + 1);
            }
            if f >= SF_FN {
                fail_at(1, 0);
            }
            sf_gi = f;
            let c = sf_tv(j + 1);
            if sf_tk(j + 1) == TK_IDENT && sf_const_at(c, j + 1) {
                if c >= SYM_CAP {
                    fail_at(1, 0);
                }
                return cn_val[c];
            }
            return SF_INF;
        }
        j = j + 1;
    }
    return SF_INF;
}

// The "{" of the body of the if or while at t, or SF_NONE.
fn mm_body(t: u64, e: u64) -> u64 {
    let j = t + 1;
    if e > MAX_TOK {
        fail_at(1, 0);
    }
    let steps = 0;
    while steps < MAX_TOK && j < e fuel MAX_TOK {
        steps = steps + 1;
        if sf_isp(j, P_LP) || sf_isp(j, P_LS) {
            let m = sf_match(j);
            if m <= j {
                return SF_NONE;
            }
            j = m;
        } else if sf_isp(j, P_LB) {
            return j;
        }
        j = j + 1;
    }
    return SF_NONE;
}

// The trips of the loops open from depth l0: numeric (mm_tn) and, when
// one of them has only a fuel of 2^32 or more and a symbolic bound, that
// one's parameter position + 1 and rest (mm_tp, mm_tr; mm_tp 0: none).
var mm_tn: u64;
var mm_tp: u64;
var mm_tr: u64;
@total fn mm_trips(l0: u64) -> u64 {
    mm_tn = 1;
    mm_tp = 0;
    mm_tr = 0;
    let i = l0;
    while i < mm_nl && i < MM_LD fuel MM_LD {
        let n = mm_ln[i];
        if mm_lp[i] != 0 && mm_tp == 0 && n >= 4294967296 {
            mm_tp = mm_lp[i];
            mm_tr = mm_lr[i];
        } else {
            mm_tn = sf_smul(mm_tn, n);
        }
        i = i + 1;
    }
    return 0;
}

// Add size form s times the trips of the loops from depth l0 to form d;
// 1 when d then has no bound.
@total fn mm_count(d: u64, s: u64, l0: u64) -> u64 {
    mm_trips(l0);
    if mm_tp != 0 && mm_tp <= IC_NP {
        if mm_isc(s) {
            // C * N * (p + r): linear in the parameter
            let c = sf_smul(mm_at(s, 0), mm_tn);
            let k = MM_P0 + mm_tp - 1;
            mm_put(d, k, sf_sadd(mm_at(d, k), sf_smul(c, MM_ONE)));
            mm_put(d, 0, sf_sadd(mm_at(d, 0), sf_smul(c, mm_tr)));
            return mm_isinf(d);
        }
        // else that loop at its numeric trips
        let i = l0;
        while i < mm_nl && i < MM_LD fuel MM_LD {
            if mm_lp[i] == mm_tp && mm_ln[i] >= 4294967296 {
                mm_tn = sf_smul(mm_tn, mm_ln[i]);
            }
            i = i + 1;
        }
    }
    mm_addk(d, s, mm_tn);
    return mm_isinf(d);
}

// The value of the literal or unshadowed const at token t, or SF_NONE.
fn mm_kval(t: u64) -> u64 {
    if t >= MAX_TOK {
        return SF_NONE;
    }
    if sf_tk(t) == TK_NUM {
        return sf_tv(t);
    }
    let v = sf_tv(t);
    if sf_tk(t) == TK_IDENT && v < SYM_CAP && cn_def[v] != 0 && !sf_isp(t + 1, P_LP) {
        return cn_val[v];
    }
    return SF_NONE;
}

// Whether every assignment to global g (or its elements) in the program
// stores a literal or const of at least k, and no function has a local
// of its name: a mark "g < k" turns false for good the first time its
// block runs (per element).
fn mm_gvar_hw(g: u64, k: u64) -> u64 {
    if g >= SYM_CAP {
        fail_at(1, 0);
    }
    let i = 0;
    while i < n_fl && i < SF_FN fuel SF_FN {
        let t = sf_bs[i];
        let e = sf_be[i];
        if e > MAX_TOK - 2 {
            fail_at(1, 0);
        }
        while t < e fuel MAX_TOK {
            if t > 0 && sf_tk(t) == TK_IDENT && sf_tv(t) == g && !sf_isp(t - 1, P_DOT) {
                if sf_iskw(t - 1, S_LET) || sf_isp(t + 1, P_COLON) {
                    return 0;
                }
                if sf_place_at(t) == g && sf_isp(sf_ple, P_EQ) {
                    let r = sf_ple + 1;
                    if r >= MAX_TOK - 1 {
                        fail_at(1, 0);
                    }
                    let v = mm_kval(r);
                    if v == SF_NONE || v < k || !sf_isp(r + 1, P_SEMI) {
                        return 0;
                    }
                }
            }
            t = t + 1;
        }
        i = i + 1;
    }
    return 1;
}

// Whether the call at r (a name and its "(") never returns 0: an
// allocation intrinsic (it traps when the mapping fails), a call of a
// fresh function (safety.tl sf_fresh), or of a function whose every
// return gives an allocation's result held in a local with one
// declaration and no other assignment, or a nonzero literal, or 0 right
// after a call that never returns (cost.tl ic_noret: a halt).
fn mm_call_nz(r: u64) -> u64 {
    return mm_call_nzd(3, r);
}

// Whether function g, after "let x = ...", halts when x is 0: it holds
// "if x == 0 { H(...); ... }" with H a call that never returns (cost.tl
// ic_noret), or "if x == 0 { return ... }" is absent and every path... (only
// the first form).
fn mm_zhalt(g: u64, x: u64) -> u64 {
    if g >= SF_FN {
        fail_at(1, 0);
    }
    let t = sf_bs[g];
    let e = sf_be[g];
    if t == 0 || e > MAX_TOK - 8 {
        return 0;
    }
    while t < e fuel MAX_TOK {
        if sf_iskw(t, S_IF) && sf_tk(t + 1) == TK_IDENT && sf_tv(t + 1) == x && sf_isp(t + 2, P_EQEQ) && sf_tk(t + 3) == TK_NUM && sf_tv(t + 3) == 0 && sf_isp(t + 4, P_LB) && sf_tk(t + 5) == TK_IDENT && sf_isp(t + 6, P_LP) && (sf_tv(t + 5) == S_EXIT || ic_noret(sf_tv(t + 5))) {
            return 1;
        }
        t = t + 1;
    }
    return 0;
}

// Function g's "if x == 0 { ... x = E; ... }" at its body's top level
// (the condition exactly that, E's statement at the block's top level,
// x a local), with no return before the block and no assignment to x
// after it: E's assignment's token x (SF_NONE: no such shape). After the
// block x is E's value or the nonzero one it had.
fn mm_zfill(g: u64, x: u64) -> u64 {
    if g >= SF_FN {
        fail_at(1, 0);
    }
    let t = sf_bs[g];
    let e = sf_be[g];
    if t == 0 || e > MAX_TOK - 8 || t >= e {
        return SF_NONE;
    }
    let j = t + 1;
    let d = 0;
    let at = SF_NONE;
    let be = 0;
    let steps = 0;
    while steps < MAX_TOK && j < e fuel MAX_TOK {
        steps = steps + 1;
        if sf_isp(j, P_LB) {
            d = sf_sadd(d, 1);
        } else if sf_isp(j, P_RB) {
            if d > 0 {
                d = d - 1;
            }
        } else if sf_iskw(j, S_RETURN) && at == SF_NONE {
            return SF_NONE;
        } else if sf_tk(j) == TK_IDENT && sf_tv(j) == x && sf_isp(j + 1, P_EQ) && j > be && be != 0 {
            return SF_NONE;
        } else if d == 0 && at == SF_NONE && sf_iskw(j, S_IF) && sf_tk(j + 1) == TK_IDENT && sf_tv(j + 1) == x && sf_isp(j + 2, P_EQEQ) && sf_tk(j + 3) == TK_NUM && sf_tv(j + 3) == 0 && sf_isp(j + 4, P_LB) {
            let lb = j + 4;
            let rb = sf_match(lb);
            if rb <= lb || rb >= e {
                return SF_NONE;
            }
            let k = lb + 1;
            let dd = 0;
            while k < rb fuel MAX_TOK {
                if sf_isp(k, P_LB) {
                    dd = sf_sadd(dd, 1);
                } else if sf_isp(k, P_RB) {
                    if dd > 0 {
                        dd = dd - 1;
                    }
                } else if dd == 0 && at == SF_NONE && sf_tk(k) == TK_IDENT && sf_tv(k) == x && sf_isp(k + 1, P_EQ) && (sf_isp(k - 1, P_SEMI) || sf_isp(k - 1, P_LB) || sf_isp(k - 1, P_RB)) {
                    at = k;
                }
                k = k + 1;
            }
            if at == SF_NONE {
                return SF_NONE;
            }
            be = rb;
            j = rb;
        }
        j = j + 1;
    }
    return at;
}

// mm_call_nz with dep levels of calls left: a function whose every
// return is "return CALL(...);" of a call that never returns 0, or a
// local whose one declaration holds such a call (or any call, when the
// function halts on the local being 0: mm_zhalt), or a nonzero literal,
// or 0 right after a call that never returns.
@rec(4) fn mm_call_nzd(dep: u64, r: u64) -> u64 {
    if dep == 0 || r >= MAX_TOK - 2 || sf_tk(r) != TK_IDENT || !sf_isp(r + 1, P_LP) {
        return 0;
    }
    let v = sf_tv(r);
    if !sf_user(v) {
        return v == S_ARENA || v == S_MMAP || (v == S_SYSCALL6 && sf_alloc_at(r));
    }
    if sf_fresh(v) {
        return 1;
    }
    let g = sf_fn_of(v);
    if g >= SF_FN {
        fail_at(1, 0);
    }
    let t = sf_bs[g];
    let e = sf_be[g];
    if t == 0 || e > MAX_TOK - 4 {
        return 0;
    }
    let any = 0;
    while t < e fuel MAX_TOK {
        if sf_iskw(t, S_RETURN) {
            let x = t + 1;
            if sf_tk(x) == TK_NUM && sf_isp(x + 1, P_SEMI) {
                if sf_tv(x) == 0 {
                    // only right after a call that never returns: "h(...); return 0;"
                    if t < 2 || !sf_isp(t - 1, P_SEMI) || !sf_isp(t - 2, P_RP) {
                        return 0;
                    }
                    let lp = mm_lp_of(t - 2);
                    if lp == SF_NONE || lp == 0 || sf_tk(lp - 1) != TK_IDENT || !ic_noret(sf_tv(lp - 1)) {
                        return 0;
                    }
                }
            } else if sf_tk(x) == TK_IDENT && sf_isp(x + 1, P_LP) {
                let m = sf_match(x + 1);
                if m >= MAX_TOK - 1 || !sf_isp(m + 1, P_SEMI) || !mm_call_nzd(dep - 1, x) {
                    return 0;
                }
                any = 1;
            } else if sf_tk(x) == TK_IDENT && sf_isp(x + 1, P_SEMI) {
                let d = mm_letdef(g, sf_tv(x));
                if d == SF_NONE {
                    // "if x == 0 { x = NZ; ... }" at the body's top level
                    // before every return, x not assigned after it
                    let fb = mm_zfill(g, sf_tv(x));
                    if fb == SF_NONE || fb >= t || fb >= MAX_TOK - 2 {
                        return 0;
                    }
                    let r = fb + 2;
                    let nz = sf_tk(r) == TK_NUM && sf_tv(r) != 0 && sf_isp(r + 1, P_SEMI);
                    if !nz {
                        if !(sf_tk(r) == TK_IDENT && sf_isp(r + 1, P_LP)) {
                            return 0;
                        }
                        let rm = sf_match(r + 1);
                        if rm >= MAX_TOK - 1 || !sf_isp(rm + 1, P_SEMI) || !mm_call_nzd(dep - 1, r) {
                            return 0;
                        }
                    }
                    any = 1;
                } else {
                    if d >= MAX_TOK - 2 {
                        return 0;
                    }
                    if !(sf_tk(d) == TK_IDENT && sf_isp(d + 1, P_LP)) {
                        return 0;
                    }
                    let dm = sf_match(d + 1);
                    if dm >= MAX_TOK - 1 || !sf_isp(dm + 1, P_SEMI) {
                        return 0;
                    }
                    if !mm_zhalt(g, sf_tv(x)) && !mm_call_nzd(dep - 1, d) {
                        return 0;
                    }
                    any = 1;
                }
            } else {
                return 0;
            }
        }
        t = t + 1;
    }
    return any;
}

// The "(" matching the ")" at t, or SF_NONE (a backward scan).
fn mm_lp_of(t: u64) -> u64 {
    if t >= MAX_TOK {
        return SF_NONE;
    }
    let j = t;
    let d = 0;
    let n = 0;
    while j > 0 && n < 4096 fuel 4096 {
        n = n + 1;
        if sf_isp(j, P_RP) {
            d = sf_sadd(d, 1);
        } else if sf_isp(j, P_LP) {
            if d == 0 {
                return SF_NONE;
            }
            d = d - 1;
            if d == 0 {
                return j;
            }
        }
        j = j - 1;
    }
    return SF_NONE;
}

// Whether the right side at r of function i (ending at ";") is nonzero:
// safety.tl's fresh right sides, or a call mm_call_nz keeps.
fn mm_rhs_nz(i: u64, r: u64) -> u64 {
    if r >= MAX_TOK - 2 {
        fail_at(1, 0);
    }
    if sf_rhs_fresh(i, r) {
        return 1;
    }
    if sf_tk(r) == TK_IDENT && sf_isp(r + 1, P_SEMI) && !sf_user(sf_tv(r)) {
        // a local whose one declaration holds such a call
        let d = mm_letdef(i, sf_tv(r));
        if d == SF_NONE || d >= MAX_TOK - 2 || sf_tk(d) != TK_IDENT || !sf_isp(d + 1, P_LP) {
            return 0;
        }
        return mm_call_nz(d) && sf_isp(sf_match(d + 1) + 1, P_SEMI);
    }
    return mm_call_nz(r) && sf_isp(sf_match(r + 1) + 1, P_SEMI);
}

// Whether every assignment to global scalar g in the program stores an
// allocation, a fresh function's result (safety.tl sf_fresh: it halts
// rather than return 0) or a nonzero literal, and no function has a local
// of its name: once nonzero, g stays nonzero (cached in mm_gfr: 1 yes, 2
// no).
var mm_gfr: [u8; SYM_CAP];
var mm_gfo: [u8; SYM_CAP];
var mm_gfr1: u64;
// With "== 1" guards: every assignment stores the literal 1.
fn mm_gflag(g: u64) -> u64 {
    if g >= SYM_CAP {
        fail_at(1, 0);
    }
    if mm_gfo[g] != 0 {
        return mm_gfo[g] == 1;
    }
    let sv = mm_gfr[g];
    mm_gfr[g] = 0;
    mm_gfr1 = 1;
    let ok = mm_gfresh(g);
    mm_gfr1 = 0;
    mm_gfr[g] = sv;
    mm_gfo[g] = 2;
    if ok {
        mm_gfo[g] = 1;
    }
    return ok;
}

fn mm_gfresh(g: u64) -> u64 {
    if g >= SYM_CAP {
        fail_at(1, 0);
    }
    if mm_gfr[g] != 0 && mm_gfr1 == 0 {
        return mm_gfr[g] == 1;
    }
    mm_gfr[g] = 2;
    let i = 0;
    while i < n_fl && i < SF_FN fuel SF_FN {
        let t = sf_bs[i];
        let e = sf_be[i];
        if e > MAX_TOK - 2 {
            fail_at(1, 0);
        }
        while t < e fuel MAX_TOK {
            if t > 0 && sf_tk(t) == TK_IDENT && sf_tv(t) == g && !sf_isp(t - 1, P_DOT) {
                if sf_iskw(t - 1, S_LET) || sf_isp(t + 1, P_COLON) || sf_isp(t + 1, P_LS) {
                    return 0;
                }
                if sf_isp(t + 1, P_EQ) {
                    let r = t + 2;
                    if r >= MAX_TOK - 2 {
                        fail_at(1, 0);
                    }
                    let lit = sf_tk(r) == TK_NUM && sf_tv(r) != 0 && sf_isp(r + 1, P_SEMI);
                    if mm_gfr1 != 0 {
                        lit = sf_tk(r) == TK_NUM && sf_tv(r) == 1 && sf_isp(r + 1, P_SEMI);
                        if !lit {
                            return 0;
                        }
                    } else if !lit && !mm_rhs_nz(i, r) {
                        return 0;
                    }
                }
            }
            t = t + 1;
        }
        i = i + 1;
    }
    mm_gfr[g] = 1;
    return 1;
}

// A first-use function without @once (inferred, default on): its body
// opens with "if ... || G != 0 || ... { return E; }" (no else), G a global
// scalar mm_gfresh keeps, and the first statement after it that calls
// anything is "G = <allocation or fresh call>;" at the body's top level.
// Its rest runs only with G == 0, and allocates nothing before G turns
// nonzero for good: the rest allocates once in the program. Returns the
// rest's first token (SF_NONE: no such shape).
fn mm_infer_once(f: u64) -> u64 {
    if f >= SF_FN {
        fail_at(1, 0);
    }
    let b = sf_bs[f];
    let e = sf_be[f];
    if b == 0 || e > MAX_TOK - 8 || b >= e {
        return SF_NONE;
    }
    let t = b + 1;
    if !sf_iskw(t, S_IF) {
        return SF_NONE;
    }
    let lb = mm_body(t, e);
    if lb == SF_NONE || lb >= e {
        return SF_NONE;
    }
    let m = sf_match(lb);
    if m >= e {
        return SF_NONE;
    }
    if sf_iskw(m + 1, S_ELSE) || !sf_iskw(lb + 1, S_RETURN) {
        return SF_NONE;
    }
    let sc = sf_find_p(lb + 1, P_SEMI);
    if sc >= MAX_TOK - 1 || sc + 1 != m {
        return SF_NONE;
    }
    // a term "G != 0" (or "G == 1") between || at the condition's top level
    let g = SF_NONE;
    let gk = 0;
    let k = t + 1;
    let st = k;
    let steps = 0;
    while steps < MAX_TOK && k <= lb fuel MAX_TOK {
        steps = steps + 1;
        if k < lb && (sf_isp(k, P_LP) || sf_isp(k, P_LS)) {
            let q = sf_match(k);
            if q <= k || q >= lb {
                return SF_NONE;
            }
            k = q;
        } else if k < lb && sf_isp(k, P_ANDAND) {
            return SF_NONE;
        } else if k == lb || sf_isp(k, P_OROR) {
            if k == st + 3 && sf_tk(st) == TK_IDENT && sf_tk(st + 2) == TK_NUM && g == SF_NONE {
                let v = sf_tv(st);
                let ne0 = sf_isp(st + 1, P_NE) && sf_tv(st + 2) == 0;
                let eq1 = sf_isp(st + 1, P_EQEQ) && sf_tv(st + 2) == 1;
                if v < SYM_CAP && gv_def[v] != 0 && !sf_user(v) && (ne0 || eq1) {
                    g = v;
                    gk = eq1;
                }
            }
            st = k + 1;
        }
        k = k + 1;
    }
    if g == SF_NONE || mm_haslet(f, g) {
        return SF_NONE;
    }
    if gk == 0 && mm_gfresh(g) == 0 {
        return SF_NONE;
    }
    if gk == 1 && mm_gflag(g) == 0 {
        return SF_NONE;
    }
    // the first statement after the guard that calls anything sets G; or
    // G is set at the body's top level after calls, with no return before
    // it and no way back into f from them (a call that never comes back
    // leaves the process): the rest runs whole on the first call
    let j = m + 1;
    let d = 0;
    let call = 0;
    while j < e fuel MAX_TOK {
        if sf_isp(j, P_LB) {
            d = sf_sadd(d, 1);
        } else if sf_isp(j, P_RB) {
            if d == 0 {
                return SF_NONE;
            }
            d = d - 1;
        } else if gk == 1 && d == 0 && sf_tk(j) == TK_IDENT && sf_tv(j) == g && sf_isp(j + 1, P_EQ) && sf_tk(j + 2) == TK_NUM && sf_tv(j + 2) == 1 && sf_isp(j + 3, P_SEMI) && (sf_isp(j - 1, P_SEMI) || sf_isp(j - 1, P_RB) || j == m + 1) {
            if call == 0 || mm_selfreach(f) == 0 {
                return m + 1;
            }
            return SF_NONE;
        } else if sf_tk(j) == TK_IDENT && sf_isp(j + 1, P_LP) {
            if gk == 0 && d == 0 && j >= 3 && sf_isp(j - 1, P_EQ) && sf_tk(j - 2) == TK_IDENT && sf_tv(j - 2) == g && (sf_isp(j - 3, P_SEMI) || sf_isp(j - 3, P_RB) || j - 2 == m + 1) && sf_isp(sf_match(j + 1) + 1, P_SEMI) {
                if call == 0 || mm_selfreach(f) == 0 {
                    return m + 1;
                }
                return SF_NONE;
            }
            call = 1;
        } else if gk == 0 && d == 0 && call != 0 && sf_tk(j) == TK_IDENT && sf_tv(j) == g && sf_isp(j + 1, P_EQ) && j >= 1 && (sf_isp(j - 1, P_SEMI) || sf_isp(j - 1, P_RB)) && mm_rhs_nz(f, j + 2) {
            if mm_selfreach(f) == 0 {
                return m + 1;
            }
            return SF_NONE;
        } else if sf_iskw(j, S_RETURN) {
            return SF_NONE;
        }
        j = j + 1;
    }
    return SF_NONE;
}

// Whether f can call itself again (a path of calls from f back to f).
fn mm_selfreach(f: u64) -> u64 {
    if f >= SF_FN {
        fail_at(1, 0);
    }
    let i = 0;
    while i < n_fl && i < SF_FN fuel SF_FN {
        mm_seen[i] = 0;
        i = i + 1;
    }
    let nq = 0;
    let e0 = sf_ef[f];
    let ee0 = sf_eend(f);
    while e0 < ee0 fuel SF_MAXE {
        let y = sf_edge[e0];
        if y >= SF_FN {
            fail_at(1, 0);
        }
        if y == f {
            return 1;
        }
        if mm_seen[y] == 0 && nq < SF_FN {
            mm_seen[y] = 1;
            sf_stk[nq] = y;
            nq = nq + 1;
        }
        e0 = e0 + 1;
    }
    let h = 0;
    while h < nq && h < SF_FN fuel SF_FN {
        let x = sf_stk[h];
        h = h + 1;
        if x >= SF_FN {
            fail_at(1, 0);
        }
        let e = sf_ef[x];
        let ee = sf_eend(x);
        while e < ee fuel SF_MAXE {
            let y = sf_edge[e];
            if y >= SF_FN {
                fail_at(1, 0);
            }
            if y == f {
                return 1;
            }
            if mm_seen[y] == 0 && nq < SF_FN {
                mm_seen[y] = 1;
                sf_stk[nq] = y;
                nq = nq + 1;
            }
            e = e + 1;
        }
    }
    return 0;
}
var mm_seen: [u8; SF_FN];

// Whether every assignment to global g in the program is in a guarded
// block on g or an @once region, and stores an allocation, a fresh
// function's result or a nonzero literal (cached in mm_gok).
// First-use blocks safety.tl's guard scan leaves out (it keeps only
// blocks that call an allocation or a fresh function directly; a block
// "if G == 0 { G = nd_mmap_shared(N); }" calls a wrapper that halts
// rather than return 0): every block whose condition's || terms are all
// guards it satisfies (safety.tl sf_term_guard: "P == 0" with P assigned
// in the block, or a capacity), whatever it calls. Per token 1 inside
// one; per block its var, first and last token.
var mm_tgb: [u8; MAX_TOK];
var mm_gbv: [u64; SF_GB];
var mm_gbs: [u64; SF_GB];
var mm_gbe: [u64; SF_GB];
@capacity(SF_GB, drop) var mm_ngb: u64;

// safety.tl's sf_blk_sets and sf_term_guard with mm_rhs_nz for a "== 0"
// term's assignment (a call that never returns 0, not only a fresh one).
fn mm_blk_sets(i: u64, b: u64, e: u64, p: u64, kp: u64, z: u64) -> u64 {
    let j = b + 1;
    if p >= MAX_TOK || e > MAX_TOK - 2 {
        return 0;
    }
    while j < e fuel MAX_TOK {
        if sf_place_at(j) == sf_tv(p) && sf_isp(sf_ple, P_EQ) && sf_place_eq(j, sf_plk, p, kp) {
            let r = sf_ple + 1;
            if r >= MAX_TOK - 2 {
                return 0;
            }
            if z {
                if mm_rhs_nz(i, r) || mm_ozstmt(i, j, sf_tv(p)) {
                    return 1;
                }
            } else if !(sf_tk(r) == TK_NUM && sf_tv(r) == 0) {
                return 1;
            }
        }
        j = j + 1;
    }
    return 0;
}

var mm_gp: u64;
fn mm_term_guard(i: u64, s: u64, e: u64, b: u64, m: u64) -> u64 {
    if s >= MAX_TOK - 2 || e >= MAX_TOK || e <= s {
        return 0;
    }
    if sf_place_at(s) != 0 {
        let k = sf_plk;
        let q = sf_ple;
        if q >= MAX_TOK - 2 {
            return 0;
        }
        if sf_isp(q, P_EQEQ) && sf_tk(q + 1) == TK_NUM && sf_tv(q + 1) == 0 && q + 2 == e {
            mm_gp = s;
            return mm_blk_sets(i, b, m, s, k, 1);
        }
        if sf_isp(q, P_LT) && q + 1 < e {
            mm_gp = s;
            return mm_blk_sets(i, b, m, s, k, 0);
        }
    }
    let j = e - 1;
    if sf_isp(j, P_RS) && j >= s + 3 {
        j = j - 3;
    }
    if j > s + 1 && sf_isp(j - 1, P_GT) && sf_place_at(j) != 0 && sf_ple == e {
        mm_gp = j;
        return mm_blk_sets(i, b, m, j, sf_plk, 0);
    }
    return 0;
}

fn mm_gscan() -> u64 {
    let i = 0;
    while i < n_fl && i < SF_FN fuel SF_FN {
        let t = sf_bs[i];
        let e = sf_be[i];
        if t == 0 || e > MAX_TOK - 2 {
            e = 0;
        }
        while t < e fuel MAX_TOK {
            if sf_iskw(t, S_IF) {
                let c = t + 1;
                let lb = mm_body(t, e);
                if lb != SF_NONE && lb < e && sf_tgb[lb] == 0 {
                    let m = sf_match(lb);
                    let ok = m > lb && m < e;
                    let s0 = c;
                    let n0 = mm_ngb;
                    let j = c;
                    let steps = 0;
                    while steps < MAX_TOK && j <= lb && j < MAX_TOK - 2 && ok fuel MAX_TOK {
                        steps = steps + 1;
                        if sf_isp(j, P_LP) || sf_isp(j, P_LS) {
                            let jm = sf_match(j);
                            if jm <= j || jm >= lb {
                                ok = 0;
                            } else {
                                j = jm;
                            }
                        } else if sf_isp(j, P_ANDAND) {
                            ok = 0;
                        } else if sf_isp(j, P_OROR) || j == lb {
                            if j > s0 && mm_term_guard(i, s0, j, lb, m) && mm_ngb < SF_GB {
                                mm_gbv[mm_ngb] = sf_tv(mm_gp);
                                mm_gbs[mm_ngb] = lb;
                                mm_gbe[mm_ngb] = m;
                                mm_ngb = mm_ngb + 1;
                            } else {
                                ok = 0;
                            }
                            s0 = j + 1;
                        }
                        j = j + 1;
                    }
                    if ok {
                        let k = lb;
                        while k < m && k < MAX_TOK fuel MAX_TOK {
                            mm_tgb[k] = 1;
                            k = k + 1;
                        }
                    } else {
                        mm_ngb = n0;
                    }
                }
            }
            t = t + 1;
        }
        i = i + 1;
    }
    return 0;
}

// Whether token t (of a function) is in a guarded block on g: safety.tl's
// or mm_gscan's.
fn mm_ingb(t: u64, g: u64) -> u64 {
    let q = 0;
    while q < sf_ngb && q < SF_GB fuel SF_GB {
        if sf_gbv[q] == g && t > sf_gbs[q] && t < sf_gbe[q] {
            return 1;
        }
        q = q + 1;
    }
    q = 0;
    while q < mm_ngb && q < SF_GB fuel SF_GB {
        if mm_gbv[q] == g && t > mm_gbs[q] && t < mm_gbe[q] {
            return 1;
        }
        q = q + 1;
    }
    return 0;
}

// Whether the assignment to global g at t in function i is a first-use
// block's only statement, "if g == 0 { g = W(...); }", W a wrapper that
// maps one region and returns it or 0 (mm_mwrap; a @trusted one's literal
// returns are its failures): it runs only while g is 0 and maps nothing
// when it leaves g 0, so it can not reset g, and its block maps once.
fn mm_ozstmt(i: u64, t: u64, g: u64) -> u64 {
    if i >= SF_FN || t < 6 || t >= MAX_TOK - 4 {
        return 0;
    }
    if !(sf_iskw(t - 5, S_IF) && sf_tk(t - 4) == TK_IDENT && sf_tv(t - 4) == g && sf_isp(t - 3, P_EQEQ) && sf_tk(t - 2) == TK_NUM && sf_tv(t - 2) == 0 && sf_isp(t - 1, P_LB)) {
        return 0;
    }
    if !(sf_tk(t) == TK_IDENT && sf_tv(t) == g && sf_isp(t + 1, P_EQ) && sf_tk(t + 2) == TK_IDENT && sf_isp(t + 3, P_LP)) {
        return 0;
    }
    let m = sf_match(t + 3);
    if m <= t + 3 || m >= MAX_TOK - 2 || !sf_isp(m + 1, P_SEMI) || sf_match(t - 1) != m + 2 {
        return 0;
    }
    let n = sf_tv(t + 2);
    if !sf_user(n) {
        return 0;
    }
    return mm_mwrap(sf_fn_of(n));
}

fn mm_gvar_ok(g: u64) -> u64 {
    if g >= SYM_CAP {
        fail_at(1, 0);
    }
    if mm_gok[g] != 0 {
        return mm_gok[g] == 1;
    }
    mm_gok[g] = 2;
    let i = 0;
    while i < n_fl && i < SF_FN fuel SF_FN {
        let t = sf_bs[i];
        let e = sf_be[i];
        if e > MAX_TOK - 2 {
            fail_at(1, 0);
        }
        while t < e fuel MAX_TOK {
            if t > 0 && sf_tk(t) == TK_IDENT && sf_tv(t) == g && !sf_isp(t - 1, P_DOT) {
                if sf_iskw(t - 1, S_LET) || sf_isp(t + 1, P_COLON) {
                    return 0;
                }
                if sf_place_at(t) == g && sf_isp(sf_ple, P_EQ) {
                    let r = sf_ple + 1;
                    if r >= MAX_TOK - 1 {
                        fail_at(1, 0);
                    }
                    let lit = sf_tk(r) == TK_NUM && sf_tv(r) != 0 && sf_isp(r + 1, P_SEMI);
                    if !lit && !mm_rhs_nz(i, r) && !mm_ozstmt(i, t, g) {
                        return 0;
                    }
                }
            }
            t = t + 1;
        }
        i = i + 1;
    }
    mm_gok[g] = 1;
    return 1;
}

// The guarded block (tl0c/safety.tl sf_guard_scan) innermost around token
// t: how many times it can allocate in the program when it is a
// first-use block (its if's every term "G == 0" or "G[k] == 0", G a
// global mm_gvar_ok keeps: 1, or the array's length), else 0; mm_gend its
// last token.
var mm_gend: u64;
fn mm_guard_once(t: u64) -> u64 {
    if t >= MAX_TOK || (sf_tgb[t] == 0 && mm_tgb[t] == 0) {
        return 0;
    }
    let q = 0;
    let lb = 0;
    let g = 0;
    let found = 0;
    while q < sf_ngb && q < SF_GB fuel SF_GB {
        if t > sf_gbs[q] && t < sf_gbe[q] && (found == 0 || sf_gbs[q] > lb) {
            lb = sf_gbs[q];
            mm_gend = sf_gbe[q];
            g = sf_gbv[q];
            found = 1;
        }
        q = q + 1;
    }
    q = 0;
    while q < mm_ngb && q < SF_GB fuel SF_GB {
        if t > mm_gbs[q] && t < mm_gbe[q] && (found == 0 || mm_gbs[q] > lb) {
            lb = mm_gbs[q];
            mm_gend = mm_gbe[q];
            g = mm_gbv[q];
            found = 1;
        }
        q = q + 1;
    }
    if found == 0 {
        return 0;
    }
    if lb >= MAX_TOK {
        fail_at(1, 0);
    }
    let j = lb;
    let n = 0;
    while j > 0 && !sf_iskw(j, S_IF) && n < 4096 fuel 4096 {
        n = n + 1;
        j = j - 1;
    }
    if !sf_iskw(j, S_IF) {
        return 0;
    }
    let arr = 0;
    let hw = SF_NONE;
    let k = j + 1;
    let steps = 0;
    while steps < MAX_TOK && k < lb fuel MAX_TOK {
        steps = steps + 1;
        if k < MAX_TOK - 3 && mm_kval(k) != SF_NONE && sf_isp(k + 1, P_GT) && sf_place_at(k + 2) == g && hw == SF_NONE {
            // "K > P"
            hw = mm_kval(k);
            if sf_plk != SF_NONE {
                arr = 1;
            }
            k = sf_ple;
            if k < lb {
                if !sf_isp(k, P_OROR) {
                    return 0;
                }
                k = k + 1;
            }
            continue;
        }
        if sf_place_at(k) != g {
            return 0;
        }
        let pe = sf_ple;
        if sf_plk != SF_NONE {
            arr = 1;
        }
        if pe >= MAX_TOK - 2 {
            return 0;
        }
        if sf_isp(pe, P_EQEQ) && sf_tk(pe + 1) == TK_NUM && sf_tv(pe + 1) == 0 {
            k = pe + 2;
        } else if sf_isp(pe, P_LT) && mm_kval(pe + 1) != SF_NONE && hw == SF_NONE {
            // "P < K": a high-water mark that only ever moves to a constant
            hw = mm_kval(pe + 1);
            k = pe + 2;
        } else {
            return 0;
        }
        if k < lb {
            if !sf_isp(k, P_OROR) {
                return 0;
            }
            k = k + 1;
        }
    }
    if hw != SF_NONE {
        if mm_gvar_hw(g, hw) == 0 {
            return 0;
        }
    } else if mm_gvar_ok(g) == 0 {
        return 0;
    }
    if g >= SYM_CAP {
        fail_at(1, 0);
    }
    if arr {
        let ty = gv_ty[g];
        if ty >= MAX_TY {
            fail_at(1, 0);
        }
        if ty_kind[ty] != TYK_ARR && ty_kind[ty] != TYK_ARRN {
            return 0;
        }
        // at most one element per byte
        let sz = ty_size(ty);
        if sz == 0 {
            return 0;
        }
        return sz;
    }
    return 1;
}

@total fn mm_note_ub(f: u64, t: u64, k: u64) -> u64 {
    if f >= SF_FN {
        fail_at(1, 0);
    }
    if k == 2 {
        // file mappings (page cache) are outside the bound
        return 0;
    }
    if k == 0 {
        if mm_uba[f] == 0 && t < T0_U64_MAX {
            mm_uba[f] = t + 1;
            mm_ubak[f] = mm_wk & 255;
        }
        return 0;
    }
    if mm_ub[f] == 0 && t < T0_U64_MAX {
        mm_ub[f] = t + 1;
        mm_ubk[f] = mm_wk & 255;
    }
    return 0;
}

// Attribution (mode 1): site t adds v bytes of kind k.
@total fn mm_top_add(t: u64, v: u64, k: u64) -> u64 {
    if v == 0 || t >= T0_U64_MAX {
        return 0;
    }
    let i = 0;
    let lo = 0;
    while i < MM_TOP fuel MM_TOP {
        if mm_tt[i] == t + 1 {
            mm_tv[i] = sf_sadd(mm_tv[i], v);
            return 0;
        }
        if lo < MM_TOP && mm_tv[i] < mm_tv[lo] {
            lo = i;
        }
        i = i + 1;
    }
    if lo < MM_TOP && v > mm_tv[lo] {
        mm_tt[lo] = t + 1;
        mm_tv[lo] = v;
        mm_tk[lo] = k;
    }
    return 0;
}

// The site at token t of f (an allocation intrinsic, syscall6 or a call
// of a user function that can reach one): its sizes per kind in scratch
// forms MM_WS.. (zeroed first). 1 when it is a site.
fn mm_site(f: u64, t: u64) -> u64 {
    if t >= MAX_TOK - 1 {
        fail_at(1, 0);
    }
    let n = sf_tv(t);
    let lp = t + 1;
    mm_zero(mm_wb(MM_WS));
    mm_zero(mm_wb(MM_WS + 1));
    mm_zero(mm_wb(MM_WS + 2));
    mm_wk = 1;
    if n == S_ARENA || n == S_MMAP {
        let s = mm_argtok(lp, 0);
        if s == SF_NONE {
            return 0;
        }
        mm_arg(f, s, mm_ae, MM_WE);
        let k = 0;
        let r = 7;
        if n == S_MMAP {
            k = 1;
            r = 4095;
        }
        let b = mm_wb(MM_WS + k);
        mm_addk(b, mm_wb(MM_WE), 1);
        mm_put(b, 0, sf_sadd(mm_at(b, 0), r));
        mm_nsite = sf_sadd(mm_nsite, 1);
        return 1;
    }
    if n == S_CALL2 {
        mm_nc2 = sf_sadd(mm_nc2, 1);
        return 0;
    }
    if n == S_SYSCALL6 {
        let nr = mm_argc(f, lp, 0, 0);
        if nr == SF_NONE {
            let fs = sf_fs(f);
            if (sf_attr[fs] & SF_A_TRUSTED) != 0 || sf_trs[fs] != 0 {
                mm_ntsys = sf_sadd(mm_ntsys, 1);
                return 0;
            }
            mm_put(mm_wb(MM_WS + 1), 0, SF_INF);
            return 1;
        }
        if nr == 56 || nr == 57 || nr == 58 {
            mm_nfork = sf_sadd(mm_nfork, 1);
            return 0;
        }
        if nr == 12 {
            mm_put(mm_wb(MM_WS + 1), 0, SF_INF);
            return 1;
        }
        if nr != 9 && nr != 25 {
            return 0;
        }
        // mmap(addr, len, prot, flags, fd, off); mremap(old, olen, nlen, ...)
        let li = 1;
        if nr == 25 {
            li = 2;
        }
        let s = mm_argtok(lp, li + 1);
        if s == SF_NONE {
            return 0;
        }
        let k = 1;
        if nr == 9 {
            let fl = mm_argc(f, lp, 4, 1);
            if fl != SF_NONE && (fl & 16) != 0 {
                // MAP_FIXED: replaces pages of a mapping already counted
                return 0;
            }
            if fl == SF_NONE || (fl & 32) == 0 {
                // a descriptor's pages: a file's page cache when the
                // mapping cannot write them (PROT_WRITE clear: shared with
                // the cache, never dirtied), else memory (a memfd's shmem,
                // a private copy-on-write mapping)
                let pr = mm_argc(f, lp, 3, 0);
                if mm_neg1(f, lp, 5) == 0 && pr != SF_NONE && (pr & 2) == 0 {
                    k = 2;
                }
            }
            if fl != SF_NONE && (fl & 1) != 0 {
                // MAP_SHARED: the private walk (mm_tpriv) counts it as the
                // tree's once, in the process that maps it
                mm_shd[f] = 1;
                if mm_pv != 0 {
                    k = 2;
                }
            }
        }
        s = mm_argtok(lp, li + 1);
        mm_arg(f, s, mm_ae, MM_WE);
        let b = mm_wb(MM_WS + k);
        mm_addk(b, mm_wb(MM_WE), 1);
        mm_put(b, 0, sf_sadd(mm_at(b, 0), 4095));
        mm_nsite = sf_sadd(mm_nsite, 1);
        return 1;
    }
    if !sf_user(n) {
        return 0;
    }
    let g = sf_fn_of(n);
    if g >= SF_FN {
        fail_at(1, 0);
    }
    if mm_may[g] == 0 {
        return 0;
    }
    if mm_mode == 1 {
        return 1;
    }
    mm_wk = 3;
    if mm_st[g] != 2 {
        // into a cycle that can reach an allocation: no bound for the kinds
        // it can reach (the cycle's other kinds come only from its members'
        // sites, of which there are none)
        mm_wk = 2;
        if (mm_mayk[g] & 1) != 0 {
            mm_put(mm_wb(MM_WS), 0, SF_INF);
        }
        if (mm_mayk[g] & 2) != 0 {
            mm_put(mm_wb(MM_WS + 1), 0, SF_INF);
        }
        return 1;
    }
    // the callee's forms, its parameters replaced by the arguments' forms
    let j = 0;
    while j < IC_NP fuel IC_NP {
        mm_zero(mm_wb(MM_WA + j));
        let used = mm_at(mm_fb(g, 0), MM_P0 + j) != 0 || mm_at(mm_fb(g, 1), MM_P0 + j) != 0 || mm_at(mm_fb(g, 2), MM_P0 + j) != 0;
        if used {
            let s = mm_argtok(lp, j);
            if s == SF_NONE {
                mm_put(mm_wb(MM_WA + j), 0, SF_INF);
            } else {
                mm_arg(f, s, mm_ae, MM_WE);
                mm_copy(mm_wb(MM_WA + j), mm_wb(MM_WE));
            }
        }
        j = j + 1;
    }
    let k = 0;
    while k < MM_K fuel MM_K {
        let src = mm_fb(g, k);
        let b = mm_wb(MM_WS + k);
        let i = 0;
        while i < MM_P0 fuel MM_P0 {
            mm_put(b, i, sf_sadd(mm_at(b, i), mm_at(src, i)));
            i = i + 1;
        }
        let jj = 0;
        while jj < IC_NP fuel IC_NP {
            let c = mm_at(src, MM_P0 + jj);
            if c != 0 {
                mm_addfx(b, mm_wb(MM_WA + jj), c);
            }
            jj = jj + 1;
        }
        k = k + 1;
    }
    return 1;
}

// d = the larger of d and s, slot by slot (with nonnegative inputs, a
// bound of both).
@total fn mm_maxin(d: u64, s: u64) -> u64 {
    let k = 0;
    while k < MM_V fuel MM_V {
        if mm_at(s, k) > mm_at(d, k) {
            mm_put(d, k, mm_at(s, k));
        }
        k = k + 1;
    }
    return 0;
}

// Whether block lb (its "{") ends with a return statement at its top
// level and holds no break or continue: every path through it returns
// (or traps), so it runs at most once per call even inside a loop, and
// what follows it in the function does not run after it.
fn mm_ereturn(lb: u64) -> u64 {
    let rb = sf_match(lb);
    if lb >= MAX_TOK - 1 || rb <= lb + 1 || rb >= MAX_TOK {
        return 0;
    }
    let j = lb + 1;
    let d = 0;
    let ls = lb + 1;
    while j < rb fuel MAX_TOK {
        if sf_iskw(j, S_BREAK) || sf_iskw(j, S_CONTINUE) {
            return 0;
        }
        if sf_isp(j, P_LB) {
            d = sf_sadd(d, 1);
        } else if sf_isp(j, P_RB) {
            if d == 0 {
                return 0;
            }
            d = d - 1;
            if d == 0 {
                ls = j + 1;
            }
        } else if d == 0 && sf_isp(j, P_SEMI) && j + 1 < rb {
            ls = j + 1;
        }
        j = j + 1;
    }
    return ls < rb && sf_iskw(ls, S_RETURN) && sf_isp(rb - 1, P_SEMI);
}

// Child c's form of kind k (in mm_cx).
@total fn mm_cxat(c: u64, k: u64, v: u64) -> u64 {
    if c >= MM_NC || k >= MM_K || v >= MM_V {
        fail_at(1, 0);
    }
    return (c * MM_K + k) * MM_V + v;
}

// One site's three kinds at t in f, counted from loop depth l0, m times:
// dest 0 into f's forms, 1 into the once forms, 2 into child mm_cc's
// forms; mode 1 adds them to the attribution instead (not a child's).
var mm_cc: u64;
// The early-return block being walked (1), and the loop depth it starts at.
var mm_eb: u64;
var mm_ebl: u64;
fn mm_take(f: u64, t: u64, dest: u64, l0: u64, m: u64) -> u64 {
    if f >= SF_FN {
        fail_at(1, 0);
    }
    let kk = 0;
    while kk < MM_K fuel MM_K {
        let sb = mm_wb(MM_WS + kk);
        if mm_wk == 3 {
            let g = sf_fn_of(sf_tv(t));
            if g >= SF_FN {
                fail_at(1, 0);
            }
            if mm_isinf(mm_fb(g, kk)) == 0 {
                mm_wk = 1;
            }
        }
        let c = mm_wb(MM_WC);
        if dest == 0 && mm_mode == 0 && f == mm_main && l0 == 0 && mm_nl > 0 {
            if mm_count(mm_wb(MM_WR + kk), sb, 0) {
                mm_note_ub(f, t, kk);
            }
        } else if dest == 0 && mm_mode == 0 && mm_eb != 0 {
            // an early-return block's site: once per call, times the loops
            // inside the block
            let el = mm_ebl;
            if l0 > el {
                el = l0;
            }
            if mm_count(mm_wb(MM_WX + kk), sb, el) {
                mm_note_ub(f, t, kk);
            }
        } else if dest == 0 && mm_mode == 0 {
            if kk != 2 {
                mm_zero(c);
                mm_count(c, sb, l0);
                let v = mm_num(c, f);
                if v >= mm_bigv[f] && t < T0_U64_MAX {
                    mm_bigv[f] = v;
                    mm_bigt[f] = t + 1;
                }
            }
            if mm_count(mm_fb(f, kk), sb, l0) {
                mm_note_ub(f, t, kk);
            }
        } else {
            mm_zero(c);
            mm_count(c, sb, l0);
            if dest != 0 {
                mm_noparam(c, f);
            }
            if mm_mode == 0 && dest == 1 && mm_rm[f] {
                mm_hwo[f] = 1;
                if kk == 1 && mm_pv == 0 {
                    mm_res_take(t, c, m);
                }
                mm_addk(mm_wb(MM_WO + kk), c, m);
                if kk != 0 && mm_isinf(c) && mm_ub_once == 0 && t < T0_U64_MAX {
                    mm_ub_once = t + 1;
                }
            } else if mm_mode == 0 && dest == 2 && mm_pv == 0 {
                let cc = mm_cc;
                let v = 0;
                while v < MM_V fuel MM_V {
                    let x = mm_cxat(cc, kk, v);
                    if x >= 4800 {
                        fail_at(1, 0);
                    }
                    mm_cx[x] = sf_sadd(mm_cx[x], sf_smul(mm_at(c, v), m));
                    v = v + 1;
                }
                if kk != 0 && mm_isinf(c) && mm_cu[cc] == 0 && t < T0_U64_MAX {
                    mm_cu[cc] = t + 1;
                }
            } else if mm_mode == 1 && dest != 2 && !sf_user(sf_tv(t)) {
                let pf = f;
                let mul = mm_mul[f];
                if dest == 1 {
                    pf = SF_NONE;
                    mul = m;
                }
                if mm_rm[f] {
                    mm_top_add(t, sf_smul(mm_num(c, pf), mul), kk);
                }
            }
        }
        kk = kk + 1;
    }
    return 0;
}

// A block that runs at most once per call of f, inside a loop: "if L ==
// 0 {" or "if L == 0 && ... {" (no "||" in the condition) where L is a
// local of f whose every assignment but its "let L = 0;" stores a nonzero
// literal, and the block holds "L = N;" at its top level with no break or
// continue before it: the first run that gets there sets L for the rest of
// the call, and a run that does not get there leaves the call (a return or
// a trap). The block's "{", or SF_NONE.
fn mm_lonce(f: u64, t: u64, e: u64) -> u64 {
    if f >= SF_FN || t >= MAX_TOK - 6 || e > MAX_TOK - 2 {
        return SF_NONE;
    }
    if sf_tk(t + 1) != TK_IDENT || !sf_isp(t + 2, P_EQEQ) || sf_tk(t + 3) != TK_NUM || sf_tv(t + 3) != 0 {
        return SF_NONE;
    }
    let l = sf_tv(t + 1);
    let lb = mm_body(t, e);
    if lb == SF_NONE || lb >= MAX_TOK - 1 {
        return SF_NONE;
    }
    if !sf_isp(t + 4, P_LB) {
        if !sf_isp(t + 4, P_ANDAND) {
            return SF_NONE;
        }
        let j = t + 4;
        while j < lb fuel MAX_TOK {
            if sf_isp(j, P_OROR) {
                return SF_NONE;
            }
            j = j + 1;
        }
    }
    if ic_lin_pidx(ic_lin_ft(f), l) != SF_NONE {
        return SF_NONE;
    }
    // every assignment to L in f
    let i = sf_bs[f];
    let nlet = 0;
    while i < e fuel MAX_TOK {
        if i > 0 && sf_tk(i) == TK_IDENT && sf_tv(i) == l && !sf_isp(i - 1, P_DOT) {
            if sf_isp(i + 1, P_COLON) || sf_isp(i + 1, P_LS) {
                return SF_NONE;
            }
            if sf_isp(i + 1, P_EQ) {
                if i + 3 >= MAX_TOK || sf_tk(i + 2) != TK_NUM || !sf_isp(i + 3, P_SEMI) {
                    return SF_NONE;
                }
                if sf_iskw(i - 1, S_LET) {
                    if sf_tv(i + 2) != 0 {
                        return SF_NONE;
                    }
                    nlet = sf_sadd(nlet, 1);
                } else if sf_tv(i + 2) == 0 {
                    return SF_NONE;
                }
            } else if sf_iskw(i - 1, S_LET) {
                return SF_NONE;
            }
        }
        i = i + 1;
    }
    if nlet != 1 {
        return SF_NONE;
    }
    // "L = N;" at the block's top level, no break or continue before it
    let rb = sf_match(lb);
    if rb <= lb || rb >= MAX_TOK - 3 {
        return SF_NONE;
    }
    let j = lb + 1;
    let d = 0;
    while j < rb fuel MAX_TOK {
        if sf_iskw(j, S_BREAK) || sf_iskw(j, S_CONTINUE) {
            return SF_NONE;
        }
        if sf_isp(j, P_LB) {
            d = sf_sadd(d, 1);
        } else if sf_isp(j, P_RB) {
            if d == 0 {
                return SF_NONE;
            }
            d = d - 1;
        } else if d == 0 && sf_tk(j) == TK_IDENT && sf_tv(j) == l && sf_isp(j + 1, P_EQ) && (sf_isp(j - 1, P_SEMI) || sf_isp(j - 1, P_LB) || sf_isp(j - 1, P_RB)) {
            return lb;
        }
        j = j + 1;
    }
    return SF_NONE;
}

// Walk function f: its forms, the once forms and its children's forms
// (mode 0), or its sites' bytes from main and its callees' calls from main
// (mode 1: mm_mul).
fn mm_fn(f: u64) -> u64 {
    if f >= SF_FN {
        fail_at(1, 0);
    }
    if mm_mode == 0 {
        let k = 0;
        while k < MM_K fuel MM_K {
            mm_zero(mm_fb(f, k));
            k = k + 1;
        }
        mm_st[f] = 1;
    }
    let t = sf_bs[f];
    let e = sf_be[f];
    if t == 0 || e > MAX_TOK - 2 {
        mm_st[f] = 2;
        return 0;
    }
    mm_nl = 0;
    let os = sf_ors[f];
    let oe = sf_ore[f];
    if oe <= os {
        os = mm_ios[f];
        oe = sf_be[f];
        if os == 0 {
            oe = 0;
        }
    }
    let ol = 0;
    let gl = 0;
    let gend = 0;
    let gm = 0;
    // the child block being walked: its first and last token, loop depth
    let cend = 0;
    let cl = 0;
    let c0 = mm_nch;
    if mm_mode == 2 || mm_pv != 0 {
        // the tree's walks: the children pass one registered
        c0 = 0;
    }
    // early-return blocks (mode 0, not main): the one being walked ends at
    // ebend; ebtop: it starts outside every loop
    let ebend = 0;
    let ebtop = 0;
    // a block that runs at most once per call (mm_lonce): its last token,
    // the loop depth it starts at
    let lend = 0;
    let ll = 0;
    mm_eb = 0;
    mm_nfr = 0;
    mm_nux = 0;
    mm_ucp = 0;
    if mm_mode == 0 {
        let k = 0;
        while k < MM_K fuel MM_K {
            mm_zero(mm_wb(MM_WM + k));
            mm_zero(mm_wb(MM_WL + k));
            k = k + 1;
        }
    }
    while t < e fuel MAX_TOK {
        while mm_nl > 0 && mm_nl <= MM_LD && mm_le[mm_nl - 1] < t fuel MM_LD {
            mm_nl = mm_nl - 1;
        }
        if t == os && oe > os {
            ol = mm_nl;
        }
        if mm_nfr > 0 {
            mm_frame_close(f, t);
        }
        if mm_mode == 0 && sf_iskw(t, S_IF) {
            mm_frame_open(f, t, e);
        }
        if gend != 0 && t > gend {
            gend = 0;
        }
        if cend != 0 && t > cend {
            cend = 0;
        }
        if lend != 0 && t > lend {
            lend = 0;
            ll = 0;
        }
        if lend == 0 && gend == 0 && cend == 0 && mm_nl > 0 && sf_iskw(t, S_IF) {
            let lb = mm_lonce(f, t, e);
            if lb != SF_NONE {
                lend = sf_match(lb);
                ll = mm_nl;
            }
        }
        if ebend != 0 && t > ebend {
            // the block ends: its prefix and it, or (inside a loop) it
            let k = 0;
            while k < MM_K fuel MM_K {
                if ebtop {
                    mm_addk(mm_wb(MM_WP + k), mm_wb(MM_WX + k), 1);
                    mm_maxin(mm_wb(MM_WM + k), mm_wb(MM_WP + k));
                } else {
                    mm_maxin(mm_wb(MM_WL + k), mm_wb(MM_WX + k));
                }
                k = k + 1;
            }
            ebend = 0;
            mm_eb = 0;
        }
        if mm_mode == 0 && ebend == 0 && cend == 0 && gend == 0 && f != mm_main && sf_iskw(t, S_IF) && !(t >= os && t < oe) {
            let lb = mm_body(t, e);
            if lb != SF_NONE && mm_ereturn(lb) {
                ebend = sf_match(lb);
                ebtop = mm_nl == 0;
                mm_eb = 1;
                mm_ebl = mm_nl;
                let k = 0;
                while k < MM_K fuel MM_K {
                    mm_zero(mm_wb(MM_WX + k));
                    mm_copy(mm_wb(MM_WP + k), mm_fb(f, k));
                    k = k + 1;
                }
            }
        }
        if cend == 0 {
            // entering a child block this function's walk registered
            let c = c0;
            while c < mm_nch && c < MM_NC fuel MM_NC {
                if mm_cb[c] == t {
                    cend = mm_ce[c];
                    cl = mm_nl;
                    mm_cc = c;
                }
                c = c + 1;
            }
        }
        if sf_iskw(t, S_WHILE) {
            let lb = mm_body(t, e);
            if lb != SF_NONE {
                let cs = t + 1;
                let fu = mm_fuel(f, t, lb);
                let n = fu;
                let it = ic_trip[cs];
                if it != 0 && it < IC_UNB && it - 1 < n {
                    n = it - 1;
                }
                if mm_nl >= MM_LD {
                    t0_lim(7);
                }
                mm_le[mm_nl] = sf_match(lb);
                mm_ln[mm_nl] = sf_sadd(n, 1);
                mm_lp[mm_nl] = 0;
                mm_lr[mm_nl] = 0;
                let p = ic_ltp[cs];
                if p != 0 && p <= IC_NP {
                    mm_lp[mm_nl] = p;
                    mm_lr[mm_nl] = sf_sadd(ic_ltr[cs], 1);
                }
                mm_nl = mm_nl + 1;
            }
        }
        if t > 0 && sf_tk(t) == TK_IDENT && sf_isp(t + 1, P_LP) && !sf_isp(t - 1, P_DOT) {
            let in_once = t >= os && t < oe;
            if gend == 0 && in_once == 0 && (sf_tgb[t] != 0 || mm_tgb[t] != 0) {
                let g1 = mm_guard_once(t);
                if g1 != 0 {
                    gm = g1;
                    gl = mm_nl;
                    gend = mm_gend;
                }
            }
            if mm_mode == 0 && cend == 0 && mm_pv == 0 {
                let lb = mm_child_at(f, t);
                if lb != SF_NONE && mm_nch < MM_NC {
                    let c = mm_nch;
                    mm_cb[c] = lb;
                    mm_ce[c] = mm_che;
                    mm_trips(0);
                    let tn = mm_tn;
                    if mm_tp != 0 {
                        tn = SF_INF;
                    }
                    mm_cn[c] = tn;
                    mm_cu[c] = 0;
                    mm_cf[c] = f;
                    mm_ct[c] = t;
                    mm_nch = c + 1;
                } else if lb != SF_NONE {
                    mm_nch = MM_NC;
                }
            }
            if mm_mode == 0 && cend == 0 && in_once == 0 && gend == 0 && lend == 0 && ebend == 0 && mm_nl == 0 && mm_nfr == 0 && sf_tv(t) == S_SYSCALL6 {
                mm_unmap_at(f, t);
            }
            if mm_mode == 2 {
                mm_tcall(f, t, in_once, gend != 0, gl, ol, ll);
            } else if mm_site(f, t) {
                if mm_verb != 0 && mm_mode == 0 && mm_pv == 0 {
                    if cend != 0 {
                        mm_vsite(f, t, 2, cl);
                    } else if in_once {
                        mm_vsite(f, t, 1, ol);
                    } else if gend != 0 {
                        mm_vsite(f, t, 1, gl);
                    } else if mm_trt[t] != 0 {
                        mm_vsite(f, t, 1, mm_nl);
                    } else {
                        mm_vsite(f, t, 0, ll);
                    }
                }
                if cend != 0 {
                    if mm_mode == 0 {
                        mm_take(f, t, 2, cl, 1);
                    }
                } else if in_once {
                    mm_take(f, t, 1, ol, 1);
                } else if gend != 0 {
                    mm_take(f, t, 1, gl, gm);
                } else if mm_trt[t] != 0 {
                    mm_take(f, t, 1, mm_nl, 1);
                } else {
                    mm_take(f, t, 0, ll, 1);
                    if mm_mode == 0 && lend == 0 && ebend == 0 && mm_nl == 0 && mm_nfr == 0 {
                        mm_unmap_note(f, t);
                    }
                }
                // mode 1: the callee's calls from main
                let n = sf_tv(t);
                if mm_mode == 1 && sf_user(n) && cend == 0 {
                    let g = sf_fn_of(n);
                    if g >= SF_FN {
                        fail_at(1, 0);
                    }
                    let c = mm_mul[f];
                    if in_once || gend != 0 {
                        c = 1;
                        mm_trips(gl);
                        if in_once {
                            mm_trips(ol);
                        }
                    } else if mm_trt[t] != 0 {
                        c = 1;
                        mm_trips(mm_nl);
                    } else {
                        mm_trips(ll);
                    }
                    let tn = mm_tn;
                    if mm_tp != 0 {
                        tn = SF_INF;
                    }
                    mm_mul[g] = sf_sadd(mm_mul[g], sf_smul(c, tn));
                }
            }
        }
        t = t + 1;
    }
    if mm_mode == 0 {
        mm_frame_close(f, SF_INF);
        mm_nfr = 0;
        mm_unmap_fin(f);
        // a call: the most of the paths through a top-level early-return
        // block, and the rest with the largest block inside a loop
        mm_eb = 0;
        let k = 0;
        while k < MM_K fuel MM_K {
            let b = mm_fb(f, k);
            mm_addk(b, mm_wb(MM_WL + k), 1);
            mm_maxin(b, mm_wb(MM_WM + k));
            k = k + 1;
        }
        mm_st[f] = 2;
        if mm_verb != 0 && mm_pv == 0 {
            mm_vfn(f);
        }
    }
    return 0;
}

// ---- transient mappings ----
// "let x = A(...);" in f, A a mapping intrinsic (mmap(N), syscall6(9, a,
// N, ...)) or a wrapper that maps one region and returns it (mm_mwrap),
// and later in the same block, with no return, break or continue and no
// assignment to x or N between, "U(x, N);" where U unmaps its arguments
// (syscall6(11, x, N, ...) or mm_unmapper): the mapping is gone before f
// returns (or its loop goes round), so at most one of it is live at a
// time and it counts once in the process (mm_trt: the call's token).
var mm_trt: [u8; MAX_TOK];
var mm_ntr: u64;

// The size argument's first token of the mapping intrinsic call at t
// (mmap's first, syscall6(9, ...)'s third), mm_ae its end; else SF_NONE.
fn mm_szarg(t: u64) -> u64 {
    if t >= MAX_TOK - 1 {
        return SF_NONE;
    }
    let v = sf_tv(t);
    if v == S_MMAP {
        return mm_argtok(t + 1, 0);
    }
    if v == S_SYSCALL6 {
        return mm_argtok(t + 1, 2);
    }
    return SF_NONE;
}

// Whether parameter-like name v is assigned in function g ("v =").
fn mm_assigned(g: u64, v: u64) -> u64 {
    if g >= SF_FN {
        fail_at(1, 0);
    }
    let j = sf_bs[g];
    let e = sf_be[g];
    if j == 0 || e > MAX_TOK - 2 {
        return 1;
    }
    while j < e fuel MAX_TOK {
        if sf_tk(j) == TK_IDENT && sf_tv(j) == v && sf_isp(j + 1, P_EQ) {
            return 1;
        }
        j = j + 1;
    }
    return 0;
}

// Whether user function g maps one region of its first parameter's bytes
// and returns it: one mapping intrinsic (not arena_alloc) in "return
// A(...)" or "let m = A(...)" (m assigned nowhere else) with that size,
// the parameter never assigned, no fork and no call that can reach an
// allocation (mm_may), every return "return A(...)", "return m;" or a
// literal (a literal only in a @trusted wrapper: its mapping failed).
fn mm_mwrap(g: u64) -> u64 {
    return mm_mwrapd(3, g);
}

// Whether function g (dep levels of calls left) holds no allocation: no
// allocating intrinsic, no fork, and calls only functions that hold none.
@rec(4) fn mm_noalloc(dep: u64, g: u64) -> u64 {
    if dep == 0 || g >= SF_FN {
        return 0;
    }
    let t = sf_bs[g];
    let e = sf_be[g];
    if t == 0 || e > MAX_TOK - 4 {
        return 0;
    }
    while t < e fuel MAX_TOK {
        if t > 0 && sf_tk(t) == TK_IDENT && sf_isp(t + 1, P_LP) && !sf_isp(t - 1, P_DOT) {
            let n = sf_tv(t);
            if sf_user(n) {
                if mm_noalloc(dep - 1, sf_fn_of(n)) == 0 {
                    return 0;
                }
            } else if mm_isalloc(g, t) != 0 {
                return 0;
            }
        }
        t = t + 1;
    }
    return 1;
}

// mm_mwrap with dep levels of wrappers left: the one mapping may be a call
// of such a wrapper with g's first parameter as its first argument.
@rec(4) fn mm_mwrapd(dep: u64, g: u64) -> u64 {
    if dep == 0 || g >= SF_FN {
        return 0;
    }
    let t = sf_bs[g];
    let e = sf_be[g];
    if t == 0 || e > MAX_TOK - 4 || t >= e || mm_forkf[g] != 0 {
        return 0;
    }
    let site = SF_NONE;
    let m = SF_NONE;
    let p0 = SF_NONE;
    let j = t;
    while j < e fuel MAX_TOK {
        if j > 3 && sf_tk(j) == TK_IDENT && sf_isp(j + 1, P_LP) && !sf_isp(j - 1, P_DOT) {
            let n = sf_tv(j);
            if sf_user(n) {
                let h = sf_fn_of(n);
                if h >= SF_FN {
                    fail_at(1, 0);
                }
                if mm_noalloc(3, h) == 0 {
                    // the one mapping: a wrapper's, of g's first parameter
                    if site != SF_NONE || !sf_iskw(j - 1, S_RETURN) || mm_mwrapd(dep - 1, h) == 0 {
                        return 0;
                    }
                    let s = mm_argtok(j + 1, 0);
                    if s == SF_NONE || s >= MAX_TOK - 1 || mm_ae != s + 1 || sf_tk(s) != TK_IDENT {
                        return 0;
                    }
                    p0 = sf_tv(s);
                    if ic_lin_pidx(ic_lin_ft(g), p0) != 0 {
                        return 0;
                    }
                    site = j;
                }
            } else {
                let a = mm_isalloc(g, j);
                if a == 2 {
                    return 0;
                }
                if a == 1 {
                    if site != SF_NONE || n == S_ARENA {
                        return 0;
                    }
                    site = j;
                    if sf_iskw(j - 3, S_LET) && sf_tk(j - 2) == TK_IDENT && sf_isp(j - 1, P_EQ) {
                        m = sf_tv(j - 2);
                    } else if !sf_iskw(j - 1, S_RETURN) {
                        return 0;
                    }
                    let s = mm_szarg(j);
                    if s == SF_NONE || s >= MAX_TOK - 1 || mm_ae != s + 1 || sf_tk(s) != TK_IDENT {
                        return 0;
                    }
                    p0 = sf_tv(s);
                    if ic_lin_pidx(ic_lin_ft(g), p0) != 0 {
                        return 0;
                    }
                }
            }
        }
        j = j + 1;
    }
    if site == SF_NONE || mm_assigned(g, p0) {
        return 0;
    }
    if m != SF_NONE && mm_letdef(g, m) == SF_NONE {
        return 0;
    }
    let fs = sf_fs(g);
    let tr = (sf_attr[fs] & SF_A_TRUSTED) != 0 || sf_trs[fs] != 0;
    j = t;
    while j < e fuel MAX_TOK {
        if sf_iskw(j, S_RETURN) {
            let x = j + 1;
            let lit = sf_tk(x) == TK_NUM && sf_isp(x + 1, P_SEMI);
            let ok = x == site || (lit && tr) || (m != SF_NONE && sf_tk(x) == TK_IDENT && sf_tv(x) == m && sf_isp(x + 1, P_SEMI));
            if !ok {
                return 0;
            }
        }
        j = j + 1;
    }
    return 1;
}

// Whether user function u unmaps its first parameter's mapping of its
// second parameter's bytes: "syscall6(11, p0, p1, ...)" at its body's top
// level, neither parameter assigned.
fn mm_unmapper(u: u64) -> u64 {
    if u >= SF_FN {
        fail_at(1, 0);
    }
    let j = sf_bs[u];
    let e = sf_be[u];
    if j == 0 || e > MAX_TOK - 8 || j >= e {
        return 0;
    }
    let ft = ic_lin_ft(u);
    j = j + 1;
    let d = 0;
    while j < e fuel MAX_TOK {
        if sf_isp(j, P_LB) {
            d = sf_sadd(d, 1);
        } else if sf_isp(j, P_RB) {
            if d > 0 {
                d = d - 1;
            }
        } else if d == 0 && sf_tk(j) == TK_IDENT && sf_tv(j) == S_SYSCALL6 && sf_isp(j + 1, P_LP) && sf_tk(j + 2) == TK_NUM && sf_tv(j + 2) == 11 && sf_isp(j + 3, P_COMMA) && sf_tk(j + 4) == TK_IDENT && sf_isp(j + 5, P_COMMA) && sf_tk(j + 6) == TK_IDENT && sf_isp(j + 7, P_COMMA) {
            let a = sf_tv(j + 4);
            let b = sf_tv(j + 6);
            if ic_lin_pidx(ft, a) == 0 && ic_lin_pidx(ft, b) == 1 && !mm_assigned(u, a) && !mm_assigned(u, b) {
                return 1;
            }
            return 0;
        }
        j = j + 1;
    }
    return 0;
}

// Whether the let at t (the mapping's call) in f, of local x with size
// token sz, is unmapped later in its block (mm_trt's rule).
fn mm_trfree(f: u64, t: u64, x: u64, sz: u64, sze: u64) -> u64 {
    if f >= SF_FN || t >= MAX_TOK - 2 || sze > MAX_TOK || sz >= sze || sze - sz > 16 {
        return 0;
    }
    let e = sf_be[f];
    let j = sf_match(t + 1);
    if j <= t || e > MAX_TOK - 8 || j >= e || !sf_isp(j + 1, P_SEMI) {
        return 0;
    }
    j = j + 2;
    let d = 0;
    // the end of the outermost loop begun after the let that holds j (a
    // break or continue inside it stays inside the let's block)
    let le = 0;
    while j < e fuel MAX_TOK {
        if le != 0 && j > le {
            le = 0;
        }
        if sf_iskw(j, S_WHILE) && le == 0 {
            let lb = mm_body(j, e);
            if lb == SF_NONE {
                return 0;
            }
            le = sf_match(lb);
        }
        if sf_isp(j, P_LB) {
            d = sf_sadd(d, 1);
        } else if sf_isp(j, P_RB) {
            if d == 0 {
                return 0;
            }
            d = d - 1;
        } else if sf_iskw(j, S_RETURN) || ((sf_iskw(j, S_BREAK) || sf_iskw(j, S_CONTINUE)) && le == 0) {
            return 0;
        } else if sf_tk(j) == TK_IDENT && sf_isp(j + 1, P_EQ) && (sf_tv(j) == x || mm_toks_name(sz, sze, sf_tv(j))) {
            return 0;
        } else if d == 0 && sf_tk(j) == TK_IDENT && sf_isp(j + 1, P_LP) && (sf_isp(j - 1, P_SEMI) || sf_isp(j - 1, P_LB) || sf_isp(j - 1, P_RB)) {
            let n = sf_tv(j);
            let k0 = SF_NONE;
            if n == S_SYSCALL6 && sf_tk(j + 2) == TK_NUM && sf_tv(j + 2) == 11 && sf_isp(j + 3, P_COMMA) {
                k0 = 1;
            } else if sf_user(n) {
                let u = sf_fn_of(n);
                if u >= SF_FN {
                    fail_at(1, 0);
                }
                if mm_unmapper(u) {
                    k0 = 0;
                }
            }
            if k0 != SF_NONE {
                let a = mm_argtok(j + 1, k0);
                let ae = mm_ae;
                let b = mm_argtok(j + 1, k0 + 1);
                let be = mm_ae;
                if a != SF_NONE && b != SF_NONE && ae == a + 1 && sf_tk(a) == TK_IDENT && sf_tv(a) == x && mm_toks_eq(b, be, sz, sze) {
                    return 1;
                }
            }
        }
        j = j + 1;
    }
    return 0;
}

// Whether tokens [a, ae) and [b, be) are the same (at most 16).
fn mm_toks_eq(a: u64, ae: u64, b: u64, be: u64) -> u64 {
    if ae <= a || be <= b || ae > MAX_TOK || be > MAX_TOK {
        return 0;
    }
    let n = ae - a;
    if n != be - b || n > 16 {
        return 0;
    }
    let k = 0;
    while k < n fuel 16 {
        if sf_tk(a + k) != sf_tk(b + k) || sf_tv(a + k) != sf_tv(b + k) {
            return 0;
        }
        k = k + 1;
    }
    return 1;
}

// Whether name v is one of the tokens [a, ae) (at most 16).
fn mm_toks_name(a: u64, ae: u64, v: u64) -> u64 {
    if ae <= a || ae > MAX_TOK {
        return 1;
    }
    let n = ae - a;
    if n > 16 {
        return 1;
    }
    let k = 0;
    while k < n fuel 16 {
        if sf_tk(a + k) == TK_IDENT && sf_tv(a + k) == v {
            return 1;
        }
        k = k + 1;
    }
    return 0;
}

fn mm_trscan() -> u64 {
    let i = 0;
    while i < n_fl && i < SF_FN fuel SF_FN {
        let t = sf_bs[i];
        let e = sf_be[i];
        if t == 0 || e > MAX_TOK - 2 {
            e = 0;
        }
        while t < e fuel MAX_TOK {
            if t > 3 && sf_iskw(t - 3, S_LET) && sf_tk(t - 2) == TK_IDENT && sf_isp(t - 1, P_EQ) && sf_tk(t) == TK_IDENT && sf_isp(t + 1, P_LP) {
                let n = sf_tv(t);
                let s = SF_NONE;
                if sf_user(n) {
                    let g = sf_fn_of(n);
                    if g >= SF_FN {
                        fail_at(1, 0);
                    }
                    if mm_mwrap(g) {
                        s = mm_argtok(t + 1, 0);
                    }
                } else if n != S_ARENA && mm_isalloc(i, t) == 1 {
                    s = mm_szarg(t);
                }
                if s != SF_NONE && mm_trfree(i, t, sf_tv(t - 2), s, mm_ae) {
                    mm_trt[t] = 1;
                    mm_ntr = sf_sadd(mm_ntr, 1);
                }
            }
            t = t + 1;
        }
        i = i + 1;
    }
    return 0;
}

// mm_may: what can reach an allocation that is not once in the program
// (over the calls outside @once regions and first-use blocks, mm_e2);
// mm_forkf: what forks itself; mm_rm: what main reaches.
fn mm_prep() -> u64 {
    let i = 0;
    while i < n_fl && i < SF_FN fuel SF_FN {
        mm_ef2[i] = mm_ne2;
        let t = sf_bs[i];
        let e = sf_be[i];
        if t != 0 && e <= MAX_TOK - 2 {
            let io = mm_infer_once(i);
            let fsy = sf_fs(i);
            if fsy < SYM_CAP && mm_once[fsy] != 0 && t < e {
                io = t + 1;
            }
            if io != SF_NONE && sf_ore[i] <= sf_ors[i] {
                mm_ios[i] = io;
                mm_nio = sf_sadd(mm_nio, 1);
            }
            let os = sf_ors[i];
            let oe = sf_ore[i];
            if oe <= os && mm_ios[i] != 0 {
                os = mm_ios[i];
                oe = e;
            }
            let gend = 0;
            while t < e fuel MAX_TOK {
                if gend != 0 && t > gend {
                    gend = 0;
                }
                if t > 0 && sf_tk(t) == TK_IDENT && sf_isp(t + 1, P_LP) && !sf_isp(t - 1, P_DOT) {
                    let n = sf_tv(t);
                    let skip = t >= os && t < oe;
                    if skip == 0 && gend == 0 && (sf_tgb[t] != 0 || mm_tgb[t] != 0) && mm_guard_once(t) != 0 {
                        gend = mm_gend;
                    }
                    if gend != 0 {
                        skip = 1;
                    }
                    if sf_user(n) {
                        if skip == 0 {
                            if mm_ne2 >= SF_MAXE {
                                t0_lim(16);
                            }
                            mm_e2[mm_ne2] = sf_fn_of(n);
                            mm_ne2 = mm_ne2 + 1;
                        }
                    } else {
                        let a = mm_isalloc(i, t);
                        if a == 2 {
                            mm_forkf[i] = 1;
                        } else if a == 1 && skip == 0 {
                            mm_may[i] = 1;
                            if n == S_ARENA {
                                mm_mayk[i] = mm_mayk[i] | 1;
                            } else {
                                mm_mayk[i] = mm_mayk[i] | 2;
                            }
                        }
                    }
                }
                t = t + 1;
            }
        }
        let b0 = mm_ef2[i];
        if mm_ne2 < b0 {
            fail_at(1, 0);
        }
        mm_en2[i] = mm_ne2 - b0;
        i = i + 1;
    }
    let ch = 1;
    let it = 0;
    while ch && it < SF_FN fuel SF_FN {
        ch = 0;
        it = it + 1;
        let k = 0;
        while k < sf_nord && k < SF_FN fuel SF_FN {
            let x = sf_ord[k];
            if x >= SF_FN {
                fail_at(1, 0);
            }
            if mm_mayk[x] != 3 {
                let e = mm_ef2[x];
                let n = mm_en2[x];
                if e > SF_MAXE || n > SF_MAXE - e {
                    fail_at(1, 0);
                }
                let q = 0;
                while q < n && q < SF_MAXE fuel SF_MAXE {
                    let ix = e + q;
                    if ix >= SF_MAXE {
                        fail_at(1, 0);
                    }
                    let y = mm_e2[ix];
                    if y >= SF_FN {
                        fail_at(1, 0);
                    }
                    let b = mm_mayk[x] | mm_mayk[y];
                    if b != mm_mayk[x] {
                        mm_mayk[x] = b;
                        mm_may[x] = 1;
                        ch = 1;
                    }
                    q = q + 1;
                }
            }
            k = k + 1;
        }
    }
    // what main reaches (sf_stk as the queue)
    let mf = mm_main;
    if mf >= SF_FN {
        fail_at(1, 0);
    }
    let nq = 1;
    sf_stk[0] = mf;
    mm_rm[mf] = 1;
    let h = 0;
    while h < nq && h < SF_FN fuel SF_FN {
        let x = sf_stk[h];
        h = h + 1;
        if x >= SF_FN {
            fail_at(1, 0);
        }
        let e = sf_ef[x];
        let ee = sf_eend(x);
        while e < ee fuel SF_MAXE {
            let y = sf_edge[e];
            if y >= SF_FN {
                fail_at(1, 0);
            }
            if mm_rm[y] == 0 {
                mm_rm[y] = 1;
                if nq >= SF_FN {
                    fail_at(1, 0);
                }
                sf_stk[nq] = y;
                nq = nq + 1;
            }
            e = e + 1;
        }
    }
    return 0;
}

// ---- arena regrowth (215) ----
//
// A regrow block: "if P < X ... { ... Q = ALLOC(...); ... P = E; ... }"
// with P a capacity place (a global or g[k]) of the condition, ALLOC an
// arena allocation (arena_alloc, or a call of a function that never
// returns 0 and reaches one) assigned to a place, and E not a constant:
// the buffer is replaced by a larger one and the arena never frees the
// old one. E must at least double P (2 * P, P * 2, P << n, wmul(P, 2),
// or a call passing P to a doubler: a function that holds "if ... x <
// 2 * q { x = 2 * q; }" with q that parameter and returns only x after
// it), so a buffer outgrown a little at a time is replaced a logarithmic
// number of times and what it leaves behind is at most its final size;
// else 215 at the allocation (node/voter.tl vt_keep_slot regrew to n + 64,
// 5143bacc). Default on, every function.
fn mm_dbl_q(g: u64, ai: u64) -> u64 {
    if g >= SF_FN {
        fail_at(1, 0);
    }
    let t = sf_bs[g];
    let e = sf_be[g];
    if t == 0 || e > MAX_TOK - 12 || t >= e {
        return 0;
    }
    let ft = ic_lin_ft(g);
    let x = SF_NONE;
    let be = 0;
    let d = 0;
    let j = t + 1;
    let steps = 0;
    while steps < MAX_TOK && j < e && j < MAX_TOK - 12 fuel MAX_TOK {
        steps = steps + 1;
        if sf_isp(j, P_LB) {
            d = sf_sadd(d, 1);
        } else if sf_isp(j, P_RB) {
            if d > 0 {
                d = d - 1;
            }
        } else if sf_iskw(j, S_RETURN) {
            if x == SF_NONE || j < be || sf_tk(j + 1) != TK_IDENT || sf_tv(j + 1) != x || !sf_isp(j + 2, P_SEMI) {
                return 0;
            }
        } else if x != SF_NONE && j > be && sf_tk(j) == TK_IDENT && sf_tv(j) == x && sf_isp(j + 1, P_EQ) {
            return 0;
        } else if x == SF_NONE && d == 0 && sf_iskw(j, S_IF) {
            let lb = mm_body(j, e);
            if lb != SF_NONE && lb < e && e - lb > 8 {
                let k = j + 1;
                let ks = 0;
                while ks < MAX_TOK && k < MAX_TOK - 8 && k + 4 < lb fuel MAX_TOK {
                    ks = ks + 1;
                    if sf_tk(k) == TK_IDENT && sf_isp(k + 1, P_LT) && sf_tk(k + 2) == TK_NUM && sf_tv(k + 2) == 2 && sf_isp(k + 3, P_STAR) && sf_tk(k + 4) == TK_IDENT && ic_lin_pidx(ft, sf_tv(k + 4)) == ai {
                        let xv = sf_tv(k);
                        let q = sf_tv(k + 4);
                        if sf_tk(lb + 1) == TK_IDENT && sf_tv(lb + 1) == xv && sf_isp(lb + 2, P_EQ) && sf_tk(lb + 3) == TK_NUM && sf_tv(lb + 3) == 2 && sf_isp(lb + 4, P_STAR) && sf_tk(lb + 5) == TK_IDENT && sf_tv(lb + 5) == q && sf_isp(lb + 6, P_SEMI) && sf_isp(lb + 7, P_RB) {
                            x = xv;
                            be = lb + 7;
                        }
                    }
                    k = k + 1;
                }
                if x != SF_NONE && be > j && be < MAX_TOK - 12 {
                    j = be;
                }
            }
        }
        j = j + 1;
    }
    return x != SF_NONE;
}

// Whether [s, e) of f is P (at ps, index pk) at least doubled.
fn mm_dbl1(f: u64, s: u64, e: u64, ps: u64, pk: u64) -> u64 {
    if s >= MAX_TOK - 8 || e > MAX_TOK - 2 || s >= e {
        return 0;
    }
    // 2 * P
    if sf_tk(s) == TK_NUM && sf_tv(s) >= 2 && sf_isp(s + 1, P_STAR) && sf_place_at(s + 2) != 0 && sf_ple == e && sf_place_eq(s + 2, sf_plk, ps, pk) {
        return 1;
    }
    if sf_place_at(s) != 0 && sf_place_eq(s, sf_plk, ps, pk) {
        let o = sf_ple;
        if o + 2 == e && sf_tk(o + 1) == TK_NUM && ((sf_isp(o, P_STAR) && sf_tv(o + 1) >= 2) || (sf_isp(o, P_SHL) && sf_tv(o + 1) >= 1)) {
            return 1;
        }
    }
    if sf_tk(s) != TK_IDENT || !sf_isp(s + 1, P_LP) || sf_match(s + 1) + 1 != e {
        return 0;
    }
    let v = sf_tv(s);
    if v == S_WMUL {
        let a0 = mm_argtok(s + 1, 0);
        let a0e = mm_ae;
        let a1 = mm_argtok(s + 1, 1);
        let a1e = mm_ae;
        if a0 == SF_NONE || a1 == SF_NONE || a0 >= MAX_TOK - 1 || a1 >= MAX_TOK - 1 {
            return 0;
        }
        if sf_place_at(a0) != 0 && sf_ple == a0e && sf_place_eq(a0, sf_plk, ps, pk) && a1 + 1 == a1e && mm_kval(a1) != SF_NONE && mm_kval(a1) >= 2 {
            return 1;
        }
        if sf_place_at(a1) != 0 && sf_ple == a1e && sf_place_eq(a1, sf_plk, ps, pk) && a0 + 1 == a0e && mm_kval(a0) != SF_NONE && mm_kval(a0) >= 2 {
            return 1;
        }
        return 0;
    }
    if !sf_user(v) {
        return 0;
    }
    let g = sf_fn_of(v);
    let ai = 0;
    while ai < IC_NP fuel IC_NP {
        let a = mm_argtok(s + 1, ai);
        if a == SF_NONE || a >= MAX_TOK - 1 {
            return 0;
        }
        let ae = mm_ae;
        if sf_place_at(a) != 0 && sf_ple == ae && sf_place_eq(a, sf_plk, ps, pk) {
            return mm_dbl_q(g, ai);
        }
        ai = ai + 1;
    }
    return 0;
}

fn mm_dbl(f: u64, s: u64, e: u64, ps: u64, pk: u64) -> u64 {
    if s >= MAX_TOK - 2 {
        return 0;
    }
    if s + 1 == e && sf_tk(s) == TK_IDENT && !sf_isp(s + 1, P_LP) {
        let d = mm_letdef(f, sf_tv(s));
        if d != SF_NONE {
            let de = mm_stmt_end(d);
            if de == SF_NONE || de <= d {
                return 0;
            }
            return mm_dbl1(f, d, de, ps, pk);
        }
    }
    return mm_dbl1(f, s, e, ps, pk);
}

// Block [lb, m] of f under the capacity term on P (ps, pk): 215 when it
// replaces an arena buffer and sets P to less than its double.
fn mm_regrow_blk(f: u64, lb: u64, m: u64, ps: u64, pk: u64) -> u64 {
    if f >= SF_FN || m > MAX_TOK - 4 || lb >= m || ps >= MAX_TOK {
        return 0;
    }
    let al = SF_NONE;
    let es = SF_NONE;
    let ee = SF_NONE;
    let k = lb + 1;
    while k < m fuel MAX_TOK {
        if sf_tk(k) == TK_IDENT && sf_isp(k + 1, P_LP) && sf_isp(k - 1, P_EQ) && al == SF_NONE {
            let v = sf_tv(k);
            if v == S_ARENA {
                al = k;
            } else if sf_user(v) {
                let g = sf_fn_of(v);
                if g >= SF_FN {
                    fail_at(1, 0);
                }
                if (mm_mayk[g] & 1) != 0 && (mm_mayk[g] & 2) == 0 && mm_call_nz(k) {
                    al = k;
                }
            }
        }
        if sf_tk(k) == TK_IDENT && sf_place_at(k) == sf_tv(ps) && sf_isp(sf_ple, P_EQ) && sf_place_eq(k, sf_plk, ps, pk) {
            let r = sf_ple + 1;
            let re = mm_stmt_end(r);
            if re != SF_NONE && re > r {
                es = r;
                ee = re;
            }
        }
        k = k + 1;
    }
    if al == SF_NONE || es == SF_NONE || es >= MAX_TOK - 1 {
        return 0;
    }
    if es + 1 == ee && mm_kval(es) != SF_NONE {
        return 0;
    }
    if mm_dbl(f, es, ee, ps, pk) {
        return 0;
    }
    let fsy = sf_fs(f);
    if fsy < SYM_CAP && mm_grow[fsy] != 0 {
        mm_nadd = sf_sadd(mm_nadd, 1);
        return 1;
    }
    sf_viol(215, sf_tl(al));
    return 1;
}

var mm_nadd: u64;                // regrow blocks a @mem_grow lets through
fn mm_regrow_check() -> u64 {
    let i = 0;
    while i < n_fl && i < SF_FN fuel SF_FN {
        let t = sf_bs[i];
        let e = sf_be[i];
        if t == 0 || e > MAX_TOK - 4 {
            e = 0;
        }
        while t < e fuel MAX_TOK {
            if sf_iskw(t, S_IF) {
                let lb = mm_body(t, e);
                if lb != SF_NONE && lb < e {
                    let m = sf_match(lb);
                    let s0 = t + 1;
                    let j = t + 1;
                    let steps = 0;
                    let hit = 0;
                    while steps < MAX_TOK && j <= lb && j < MAX_TOK - 2 && hit == 0 fuel MAX_TOK {
                        steps = steps + 1;
                        if j < lb && (sf_isp(j, P_LP) || sf_isp(j, P_LS)) {
                            let jm = sf_match(j);
                            if jm > j && jm < lb {
                                j = jm;
                            }
                        } else if j == lb || sf_isp(j, P_OROR) || sf_isp(j, P_ANDAND) {
                            if j > s0 && sf_place_at(s0) != 0 && sf_isp(sf_ple, P_LT) && sf_ple + 1 < j {
                                hit = mm_regrow_blk(i, lb, m, s0, sf_plk);
                            }
                            s0 = j + 1;
                        }
                        j = j + 1;
                    }
                }
            }
            t = t + 1;
        }
        i = i + 1;
    }
    return 0;
}

// ---- the pass (tlc check0, after code generation) ----

var mm_on: u64;
var mm_main: u64;
var mm_tot: u64;                 // the numeric bound
var mm_arena: u64;
var mm_maps: u64;
var mm_files: u64;
var mm_unb: u64;                 // token + 1 of a site with no bound (0: bounded)
var mm_itot: u64;                // the init phase's
var mm_iarena: u64;
var mm_imaps: u64;
var mm_ifiles: u64;

fn mm_check() -> u64 {
    let mf = sf_fi[S_MAIN];
    if mf == 0 || mf > SF_FN {
        return 0;
    }
    mm_on = 1;
    mm_gsa_scan();
    mm_gscan();
    mm_main = mf - 1;
    mm_prep();
    mm_trscan();
    mm_regrow_check();
    let w = 0;
    while w < MM_W fuel MM_W {
        mm_zero(mm_wb(w));
        w = w + 1;
    }
    mm_res_prep();
    mm_mode = 0;
    let k = 0;
    while k < sf_nord && k < SF_FN fuel SF_FN {
        mm_fn(sf_ord[k]);
        k = k + 1;
    }
    // the totals: init (main outside its loops, and the once forms), run
    // (main's loops), and their sum
    let kk = 0;
    while kk < MM_K fuel MM_K {
        let bi = mm_wb(MM_WI + kk);
        mm_copy(bi, mm_fb(mm_main, kk));
        mm_addk(bi, mm_wb(MM_WO + kk), 1);
        mm_noparam(bi, SF_NONE);
        mm_noparam(mm_wb(MM_WR + kk), SF_NONE);
        let b = mm_wb(MM_WT + kk);
        mm_copy(b, bi);
        mm_addk(b, mm_wb(MM_WR + kk), 1);
        kk = kk + 1;
    }
    let ia = mm_num(mm_wb(MM_WI), SF_NONE);
    if ia > T0_ARENA_SIZE {
        ia = T0_ARENA_SIZE;
    }
    mm_iarena = ia;
    mm_imaps = mm_num(mm_wb(MM_WI + 1), SF_NONE);
    mm_ifiles = mm_num(mm_wb(MM_WI + 2), SF_NONE);
    let it = sf_sadd(data_size, asm_len);
    it = sf_sadd(it, MM_STACK);
    it = sf_sadd(it, mm_iarena);
    mm_itot = sf_sadd(it, mm_imaps);
    let ar = mm_num(mm_wb(MM_WT), SF_NONE);
    if ar > T0_ARENA_SIZE {
        ar = T0_ARENA_SIZE;
    }
    mm_arena = ar;
    mm_maps = mm_num(mm_wb(MM_WT + 1), SF_NONE);
    mm_files = mm_num(mm_wb(MM_WT + 2), SF_NONE);
    mm_unb = 0;
    if mm_maps >= SF_INF {
        mm_unb = mm_ub[mm_main];
        if mm_unb == 0 {
            mm_unb = mm_ub_once;
        }
        if mm_unb == 0 {
            mm_unb = 1;
        }
    }
    let tot = sf_sadd(data_size, asm_len);
    tot = sf_sadd(tot, MM_STACK);
    tot = sf_sadd(tot, mm_arena);
    mm_tot = sf_sadd(tot, mm_maps);
    mm_res_fin();
    // attribution: calls from main, callers first (reverse postorder)
    mm_mode = 1;
    mm_mul[mm_main] = 1;
    let r = sf_nord;
    if r > SF_FN {
        fail_at(1, 0);
    }
    while r > 0 fuel SF_FN {
        r = r - 1;
        let x = sf_ord[r];
        if x >= SF_FN {
            fail_at(1, 0);
        }
        if mm_rm[x] && mm_may[x] {
            mm_fn(x);
        }
    }
    // the budgets: main's is the process's bound; another function's, the
    // bytes one call allocates (arena and mappings), its parameters at
    // their bounds on entry
    let fi = 0;
    while fi < n_fl && fi < SF_FN fuel SF_FN {
        let fs = sf_fs(fi);
        let bud = mm_bud[fs];
        if bud != 0 {
            mm_budget(fi, bud - 1);
        }
        fi = fi + 1;
    }
    return 0;
}

// Function f's @mem_budget(n): 213 at its first site without a bound,
// else 212 at its largest site when the bound is above n.
fn mm_budget(f: u64, n: u64) -> u64 {
    if f >= SF_FN {
        fail_at(1, 0);
    }
    let line = sf_tl(fl_tok[f]);
    let tot = 0;
    let u = 0;
    let big = mm_bigt[f];
    if f == mm_main {
        tot = mm_rtot;
        u = mm_unb;
        let i = 0;
        let best = 0;
        while i < MM_TOP fuel MM_TOP {
            if mm_tv[i] > mm_tv[best] {
                best = i;
            }
            i = i + 1;
        }
        if mm_tt[best] != 0 {
            big = mm_tt[best];
        }
    } else {
        tot = sf_sadd(mm_num(mm_fb(f, 0), f), mm_num(mm_fb(f, 1), f));
        if tot >= SF_INF {
            u = mm_ub[f];
            if u == 0 {
                u = mm_uba[f];
            }
            if u == 0 {
                u = 1;
            }
        }
    }
    if u != 0 {
        if u > 1 && u <= MAX_TOK {
            line = sf_tl(u - 1);
        }
        sf_viol(213, line);
        return 0;
    }
    if tot > n {
        // the largest site, followed into callees that are not @trusted
        // (a wrapper's own site is the call's)
        let d = 0;
        while d < 64 fuel 64 {
            d = d + 1;
            if big == 0 || big > MAX_TOK {
                break;
            }
            let bt = big - 1;
            line = sf_tl(bt);
            let v = sf_tv(bt);
            if !sf_user(v) {
                break;
            }
            let g = sf_fn_of(v);
            if g >= SF_FN {
                fail_at(1, 0);
            }
            let gs = sf_fs(g);
            if (sf_attr[gs] & SF_A_TRUSTED) != 0 || sf_trs[gs] != 0 || mm_bigt[g] == 0 {
                break;
            }
            big = mm_bigt[g];
        }
        sf_viol(212, line);
    }
    return 0;
}

@total fn mm_putw(w: u64) -> u64 {
    let i = 0;
    let k = 0;
    while k < w && i < 416 fuel 416 {
        if mm_txt[i] == 0 {
            k = k + 1;
        }
        i = i + 1;
    }
    while i < 416 && mm_txt[i] != 0 fuel 416 {
        put(mm_txt[i]);
        i = i + 1;
    }
    return 0;
}

@total fn mm_putv(v: u64) -> u64 {
    if v >= SF_INF {
        mm_putw(7);
        return 0;
    }
    put_num(v);
    return 0;
}

// String token t's bytes (at most 64; tl0c/checked.tl's mt_str reads
// them the same way).
fn mm_putstr(t: u64) -> u64 {
    if t >= MAX_TOK {
        fail_at(1, 0);
    }
    let n = tok_len[t];
    let b = tok_val[t];
    if n > 64 {
        n = 64;
    }
    if b > STR_CAP {
        return 0;
    }
    let i = 0;
    while i < n fuel 64 {
        let x = b + i;
        if x >= STR_CAP {
            return 0;
        }
        put(str_pool[x]);
        i = i + 1;
    }
    return 0;
}

// A fixed-point coefficient: its whole part, and four decimals of its
// fraction (rounded up) when it has one.
@total fn mm_putc(c: u64) -> u64 {
    if c >= SF_INF {
        mm_putw(7);
        return 0;
    }
    put_num(c >> 16);
    let fr = c & 65535;
    if fr != 0 {
        put('.');
        let d = (fr * 10000 + 65535) >> 16;
        if d > 9999 {
            d = 9999;
        }
        if d < 1000 {
            put('0');
        }
        if d < 100 {
            put('0');
        }
        if d < 10 {
            put('0');
        }
        put_num(d);
    }
    return 0;
}

// Form b: constant + coefficient * input ...
fn mm_putform(b: u64) -> u64 {
    mm_putv(mm_at(b, 0));
    let k = 1;
    while k <= mm_ni && k <= MM_NI fuel 17 {
        let c = mm_at(b, k);
        if c != 0 {
            mm_putw(9);
            mm_putc(c);
            mm_putw(10);
            mm_putstr(mm_iname[k]);
        }
        k = k + 1;
    }
    return 0;
}

// tlc check0:
//   mem bound B data D text T stack S arena A maps M files F sites N
//       trusted_sys N call2 N forks N [budget N]
//   mem form arena|maps|files C + K * NAME ...   (forms naming inputs)
//   mem unbounded line L                          (B has none)
//   mem site line L bytes N kind K                (the largest, largest first)
fn mm_report() -> u64 {
    if mm_on == 0 {
        return 0;
    }
    mm_putw(0);
    mm_putv(mm_tot);
    mm_putw(1);
    put_num(data_size);
    mm_putw(2);
    put_num(asm_len);
    mm_putw(3);
    put_num(MM_STACK);
    mm_putw(4);
    mm_putv(mm_arena);
    mm_putw(5);
    mm_putv(mm_maps);
    mm_putw(6);
    mm_putv(mm_files);
    mm_putw(18);
    put_num(mm_nsite);
    mm_putw(19);
    put_num(mm_ntsys);
    mm_putw(20);
    put_num(mm_nc2);
    mm_putw(21);
    put_num(mm_nfork);
    mm_vw2(4);
    put_num(mm_nonce);
    mm_vw2(5);
    put_num(mm_nadd);
    let bud = mm_bud[S_MAIN];
    if bud != 0 {
        mm_putw(23);
        put_num(bud - 1);
    }
    put('\n');
    mm_putw(27);
    mm_putv(mm_itot);
    mm_putw(4);
    mm_putv(mm_iarena);
    mm_putw(5);
    mm_putv(mm_imaps);
    mm_putw(6);
    mm_putv(mm_ifiles);
    put('\n');
    let ki = 0;
    while ki < MM_K fuel MM_K {
        if mm_isc(mm_wb(MM_WI + ki)) == 0 {
            mm_putw(28);
            mm_putw(14 + ki);
            put(' ');
            mm_putform(mm_wb(MM_WI + ki));
            put('\n');
        }
        ki = ki + 1;
    }
    let kk = 0;
    while kk < MM_K fuel MM_K {
        if mm_isc(mm_wb(MM_WT + kk)) == 0 {
            mm_putw(8);
            mm_putw(14 + kk);
            put(' ');
            mm_putform(mm_wb(MM_WT + kk));
            put('\n');
        }
        kk = kk + 1;
    }
    mm_total();
    mm_children();
    if mm_unb != 0 {
        mm_putw(22);
        let ut = mm_unb - 1;
        if ut < MAX_TOK {
            put_num(sf_tl(ut));
        }
        put('\n');
    }
    mm_why();
    mm_res_report();
    let done = 0;
    let n = 0;
    while n < MM_TOP fuel MM_TOP {
        n = n + 1;
        let best = MM_TOP;
        let i = 0;
        while i < MM_TOP fuel MM_TOP {
            if mm_tt[i] != 0 && ((done >> i) & 1) == 0 {
                if best >= MM_TOP {
                    best = i;
                } else if mm_tv[i] > mm_tv[best] {
                    best = i;
                }
            }
            i = i + 1;
        }
        if best >= MM_TOP {
            return 0;
        }
        let tt = mm_tt[best];
        if tt == 0 {
            return 0;
        }
        done = done | (1 << best);
        let t = tt - 1;
        mm_putw(11);
        if t < MAX_TOK {
            put_num(sf_tl(t));
        }
        mm_putw(12);
        mm_putv(mm_tv[best]);
        mm_putw(13);
        let tk = mm_tk[best];
        if tk < MM_K {
            mm_putw(14 + tk);
        }
        put('\n');
    }
    return 0;
}

// "mem total F": the whole bound as a form in the inputs: the data
// segment, code, stack and arena (numeric, at most its mapping) as its
// constant, plus the mappings' form. Finite when no input lacks a number
// of bytes per unit and the mappings have a bound for every input value.
var mm_vt2: [u8; 80] = "mem total \0mem child line \0 own \0 total \0 trusted_once \0 trusted_grow \0";
@total fn mm_vw2(w: u64) -> u64 {
    let i = 0;
    let k = 0;
    while k < w && i < 80 fuel 80 {
        if mm_vt2[i] == 0 {
            k = k + 1;
        }
        i = i + 1;
    }
    while i < 80 && mm_vt2[i] != 0 fuel 80 {
        put(mm_vt2[i]);
        i = i + 1;
    }
    return 0;
}

fn mm_total() -> u64 {
    let b = mm_wb(20);
    mm_copy(b, mm_wb(MM_WT + 1));
    let c = sf_sadd(data_size, asm_len);
    c = sf_sadd(c, MM_STACK);
    c = sf_sadd(c, mm_arena);
    mm_put(b, 0, sf_sadd(mm_at(b, 0), c));
    mm_vw2(0);
    mm_putform(b);
    put('\n');
    return 0;
}

// "mem child line L fn F own A M total T" per forked child main reaches:
// its block's own arena and mappings (numeric, inputs at their @range)
// and its process's bound, the parent's whole bound (what the parent holds
// at the fork is at most that) plus its own, the arena at most its
// mapping (the child's grows in the same mapping, copy-on-write).
fn mm_children() -> u64 {
    let c = 0;
    while c < mm_nch && c < MM_NC fuel MM_NC {
        let f = mm_cf[c];
        if f < SF_FN && mm_rm[f] != 0 {
            let k = 0;
            while k < 2 fuel 2 {
                let b = mm_wb(21 + k);
                mm_zero(b);
                let v = 0;
                while v < MM_V fuel MM_V {
                    let x = mm_cxat(c, k, v);
                    if x >= 4800 {
                        fail_at(1, 0);
                    }
                    mm_put(b, v, mm_cx[x]);
                    v = v + 1;
                }
                mm_noparam(b, f);
                k = k + 1;
            }
            let oa = mm_num(mm_wb(21), SF_NONE);
            let om = mm_num(mm_wb(22), SF_NONE);
            let ar = sf_sadd(mm_arena, oa);
            if ar > T0_ARENA_SIZE {
                ar = T0_ARENA_SIZE;
            }
            let tot = sf_sadd(data_size, asm_len);
            tot = sf_sadd(tot, MM_STACK);
            tot = sf_sadd(tot, ar);
            tot = sf_sadd(tot, om);
            let tb = mm_wb(23);
            mm_copy(tb, mm_wb(MM_WT + 1));
            mm_put(tb, 0, sf_sadd(mm_at(tb, 0), tot));
            mm_vw2(1);
            let ct = mm_cb[c];
            if ct < MAX_TOK {
                put_num(sf_tl(ct));
            }
            mm_putw(25);
            sf_put_name(sf_fs(f));
            mm_vw2(2);
            mm_putv(oa);
            put(' ');
            mm_putv(om);
            mm_vw2(3);
            mm_putform(tb);
            put('\n');
        }
        c = c + 1;
    }
    return 0;
}

// The sites that leave a function main reaches without a bound, where it
// starts: an allocation intrinsic, a call into a cycle, or a call whose
// callee has a bound but not at these arguments (at most 64 lines).
fn mm_why() -> u64 {
    let n = 0;
    let i = 0;
    while i < n_fl && i < SF_FN && n < 96 fuel SF_FN {
        let k = 0;
        while k < 2 fuel 2 {
            let u = mm_ub[i];
            let w = mm_ubk[i];
            if k == 1 {
                u = mm_uba[i];
                w = mm_ubak[i];
            }
            if mm_rm[i] && u != 0 && u <= MAX_TOK && w != 3 {
                mm_putw(24);
                put_num(sf_tl(u - 1));
                mm_putw(25);
                sf_put_name(sf_fs(i));
                put(' ');
                if k == 1 {
                    mm_putw(14);
                } else {
                    mm_putw(15);
                }
                if w == 2 {
                    mm_putw(26);
                }
                mm_why_detail(i, u - 1, 1 - k);
                put('\n');
                if n >= 96 {
                    return 0;
                }
                n = n + 1;
            }
            k = k + 1;
        }
        i = i + 1;
    }
    return 0;
}

// The why line's detail for site t of f, kind k: the trips of the loops
// around it and, for a call, the callee's form of that kind (its constant
// and parameter coefficients).
fn mm_why_detail(f: u64, t: u64, k: u64) -> u64 {
    if f >= SF_FN || t >= MAX_TOK - 1 || k >= MM_K {
        return 0;
    }
    let j = sf_bs[f];
    let e = sf_be[f];
    if e > MAX_TOK - 2 {
        return 0;
    }
    let n = 1;
    while j < t && j < e fuel MAX_TOK {
        if sf_iskw(j, S_WHILE) {
            let lb = mm_body(j, e);
            if lb != SF_NONE && lb < t && sf_match(lb) > t {
                let fu = mm_fuel(f, j, lb);
                let it = ic_trip[j + 1];
                let x = fu;
                if it != 0 && it < IC_UNB && it - 1 < x {
                    x = it - 1;
                }
                n = sf_smul(n, sf_sadd(x, 1));
            }
        }
        j = j + 1;
    }
    put(' ');
    put('x');
    mm_putv(n);
    if sf_user(sf_tv(t)) {
        let g = sf_fn_of(sf_tv(t));
        put(' ');
        sf_put_name(sf_fs(g));
        put('=');
        let b = mm_fb(g, k);
        mm_putv(mm_at(b, 0));
        let q = 0;
        while q < IC_NP fuel IC_NP {
            let c = mm_at(b, MM_P0 + q);
            if c != 0 {
                put('+');
                mm_putc(c);
                put('*');
                put('p');
                put_num(q);
                put('<');
                let s0 = mm_argtok(t + 1, q);
                if s0 != SF_NONE && s0 < MAX_TOK {
                    let a = ic_ahi[s0];
                    if a != 0 && a < IC_UNB {
                        put_num(a - 1);
                    } else {
                        put('?');
                    }
                }
            }
            q = q + 1;
        }
    }
    return 0;
}

// tlc mem0 v (mm_verb): every site's bytes per call of its function (its
// size times the loops around it, parameters at their entry bounds) and
// every walked function's forms, for finding where a bound comes from.
var mm_verb: u64;
var mm_vtx: [u8; 64] = "mem s \0 line \0 k \0 d \0 n \0mem f \0 arena \0 maps \0";

@total fn mm_vw(w: u64) -> u64 {
    let i = 0;
    let k = 0;
    while k < w && i < 64 fuel 64 {
        if mm_vtx[i] == 0 {
            k = k + 1;
        }
        i = i + 1;
    }
    while i < 64 && mm_vtx[i] != 0 fuel 64 {
        put(mm_vtx[i]);
        i = i + 1;
    }
    return 0;
}

fn mm_vsite(f: u64, t: u64, dest: u64, l0: u64) -> u64 {
    if f >= SF_FN || t >= MAX_TOK {
        return 0;
    }
    let kk = 0;
    while kk < 2 fuel 2 {
        let c = mm_wb(19);
        mm_zero(c);
        mm_count(c, mm_wb(MM_WS + kk), l0);
        let v = mm_num(c, f);
        if v != 0 {
            mm_vw(0);
            sf_put_name(sf_fs(f));
            mm_vw(1);
            put_num(sf_tl(t));
            mm_vw(2);
            put_num(kk);
            mm_vw(3);
            put_num(dest);
            mm_vw(4);
            mm_putv(v);
            put(' ');
            if sf_user(sf_tv(t)) {
                sf_put_name(sf_fs(sf_fn_of(sf_tv(t))));
            } else {
                put('*');
            }
            put('\n');
        }
        kk = kk + 1;
    }
    return 0;
}

fn mm_vfn(f: u64) -> u64 {
    if f >= SF_FN || mm_rm[f] == 0 {
        return 0;
    }
    let a = mm_num(mm_fb(f, 0), f);
    let m = mm_num(mm_fb(f, 1), f);
    if a == 0 && m == 0 {
        return 0;
    }
    mm_vw(5);
    sf_put_name(sf_fs(f));
    mm_vw(6);
    mm_putv(a);
    mm_vw(7);
    mm_putv(m);
    put(' ');
    mm_putform(mm_fb(f, 1));
    put('\n');
    return 0;
}

// ---- tlc mem0: check0's passes, then the memory report ----

var mm_w0: [u8; 8] = "mem0";

// Whether the NUL-terminated argument at a is "mem0".
@span(a, 8) fn mm_is_mem0(a: u64) -> u64 {
    let i = 0;
    while i < 5 fuel 5 {
        if load8(a + i) != mm_w0[i] {
            return 0;
        }
        if mm_w0[i] == 0 {
            return 1;
        }
        i = i + 1;
    }
    return 0;
}

// tlc mem0: the program's memory report (mm_report) and its budgets'
// violations (212, 213); exit 1 when one fails. The other checks' findings
// are check0's to report.
fn tl0c_mem0() -> u64 {
    sf_rep = 1;
    read_all();
    asm_reset();
    lx_init();
    t0_lex();
    t0_enum();
    t0_scope();
    decls();
    en_post();
    sf_check();
    sf_pv_final();
    gen_program();
    ic_check();
    let v0 = sf_nv;
    mm_check();
    mm_report();
    mm_tree();
    let v = v0;
    let bad = 0;
    while v < sf_nv && v < SF_VIO fuel SF_VIO {
        mm_putw(29);
        put_num(sf_vc[v]);
        mm_putw(30);
        put_num(sf_vl[v]);
        put('\n');
        bad = 1;
        v = v + 1;
    }
    flush();
    if bad {
        rt_fatal(1);
    }
    return 0;
}

// ---- resident bounds inside fixed mappings ----
//
//     @mem_fill(C, K, W, "reason") var g: u64;
//                 g holds a fixed mapping (one assignment in the program,
//                 from a mapping counted once: an @once region or a
//                 first-use block) whose touched bytes are at most
//                 C * K + W: entries of K bytes handed out by the fill
//                 counter C, and a window of W bytes past them (pages
//                 populated ahead). The reason says why every index the
//                 program uses with g is one C handed out (indexes read
//                 back from memory are trusted: the claim is the escape,
//                 counted). Checked (error 214 where it fails): g's one
//                 mapping is counted once in the process; C is an
//                 @mem_input (a capacity: g is indexed below it), or a
//                 fill counter: every assignment is "C = C + 1;", in a
//                 function that also reaches g (it calls a function that
//                 names g, or names it), each held by a guard before it,
//                 "if N >= CAP { ... return ...; }" at the function's top
//                 level with "N = N + 1;" in it when the increment is in
//                 the else of "if E != 0" (a free list: entries are reused
//                 before C grows, so C is at most the live count's
//                 capacity), else "if C >= CAP { ... return ...; }" in its
//                 own block; and CAP's form names an input (a capacity
//                 derived from a budget, not the mapping's own size: 214
//                 on the guard's line otherwise).
//
// The resident bound is the mapped one with each claimed mapping's
// bytes replaced by min(its size, C's form * K + W + a page): "mem
// resident" and "mem fill" lines; main's @mem_budget checks it (it is
// the mapped bound when nothing is claimed).

const MM_RC = 16;                // claims
const MM_WRX = 72;               // scratch: the claims' resident forms, as counted
const MM_WRT = 73;               // scratch: the resident maps total
const MM_WRC = 74;               // scratch: claim i's resident form (74 .. 89)
var mm_pfg: u64;                 // pending @mem_fill: the counter's token + 1
var mm_pfk: u64;
var mm_pfw: u64;
var mm_pfr: u64;
var mm_rcg: [u64; MM_RC];        // per claim: the mapping's global
var mm_rct: [u64; MM_RC];        // the counter's token
var mm_rck: [u64; MM_RC];        // entry bytes
var mm_rcw: [u64; MM_RC];        // the window
var mm_rcr: [u64; MM_RC];        // the reason's token
var mm_rcok: [u8; MM_RC];        // 1: it holds
var mm_rcm: [u64; MM_RC];        // the mapping's call token + 1
var mm_rcs: [u64; MM_RC];        // the mapping's bytes as counted (0: not counted once)
var mm_rcgl: [u64; MM_RC];       // its capacity guard's line (0: an input)
var mm_rcv: [u64; MM_RC];        // its resident bytes (numeric)
@capacity(MM_RC, fatal) var mm_nrc: u64;
var mm_rsub: u64;                // the claimed mappings' bytes taken out
var mm_rda: u64;                 // the claimed global arrays' bytes taken out of the data segment
var mm_rca: [u8; MM_RC];         // 1: claim i is a global array (BSS), not a mapping
var mm_rtot: u64;                // the resident bound
var mm_rmaps: u64;
var mm_rgl: u64;                 // the last guard's line
var mm_rbad: u64;                // the token where a counter failed, + 1
var mm_rtxt: [u8; 112] = "mem resident \0mem resident form maps \0mem fill \0 line \0 mapped \0 resident \0 by \0 cap line \0 form \0";

@total fn mm_rputw(w: u64) -> u64 {
    let i = 0;
    let k = 0;
    while k < w && i < 112 fuel 112 {
        if mm_rtxt[i] == 0 {
            k = k + 1;
        }
        i = i + 1;
    }
    while i < 112 && mm_rtxt[i] != 0 fuel 112 {
        put(mm_rtxt[i]);
        i = i + 1;
    }
    return 0;
}

// @mem_fill(C, K, W, "reason"), after its "(".
fn mm_attr_fill() -> u64 {
    if sf_tk(tp) != TK_IDENT {
        t0_fail(60);
    }
    let tc = tp;
    if tc >= MAX_TOK - 1 {
        fail_at(1, 0);
    }
    tp = tc + 1;
    want_p(P_COMMA);
    let k = ce_value(ce_expr(1));
    want_p(P_COMMA);
    let w = ce_value(ce_expr(1));
    want_p(P_COMMA);
    if sf_tk(tp) != TK_STR || k == 0 || k >= T0_U64_MAX || w >= T0_U64_MAX {
        t0_fail(60);
    }
    let tr = tp;
    if tr >= MAX_TOK - 1 {
        fail_at(1, 0);
    }
    if tok_len[tr] == 0 {
        t0_fail(60);
    }
    mm_pfg = tc + 1;
    mm_pfk = k;
    mm_pfw = w;
    mm_pfr = tr + 1;
    tp = tr + 1;
    want_p(P_RP);
    return 0;
}

@total fn mm_res_attr(name: u64) -> u64 {
    if mm_pfg == 0 || mm_pfr == 0 {
        mm_pfg = 0;
        return 0;
    }
    if mm_nrc >= MM_RC {
        t0_fail(60);
    }
    let i = mm_nrc;
    mm_rcg[i] = name;
    mm_rct[i] = mm_pfg - 1;
    mm_rck[i] = mm_pfk;
    mm_rcw[i] = mm_pfw;
    mm_rcr[i] = mm_pfr - 1;
    mm_nrc = i + 1;
    mm_pfg = 0;
    return 0;
}

// Whether function h holds "v = v + 1;".
fn mm_res_inc(h: u64, v: u64) -> u64 {
    if h >= SF_FN {
        fail_at(1, 0);
    }
    let t = sf_bs[h];
    let e = sf_be[h];
    if t == 0 || e > MAX_TOK - 8 {
        return 0;
    }
    while t < e fuel MAX_TOK {
        if sf_tk(t) == TK_IDENT && sf_tv(t) == v && sf_isp(t + 1, P_EQ) && sf_tk(t + 2) == TK_IDENT && sf_tv(t + 2) == v && sf_isp(t + 3, P_PLUS) && sf_tk(t + 4) == TK_NUM && sf_tv(t + 4) == 1 && sf_isp(t + 5, P_SEMI) {
            return 1;
        }
        t = t + 1;
    }
    return 0;
}

// The first statement "if N >= CAP { ... return ...; }" of [s, e) in h, at
// the range's own level (N == v, or with v SF_NONE any N that h
// increments): its "if" (CAP's form in scratch MM_WE, its line mm_rgl),
// else SF_NONE.
fn mm_res_guard(h: u64, s: u64, e: u64, v: u64) -> u64 {
    if e > MAX_TOK - 4 {
        return SF_NONE;
    }
    let j = s;
    let steps = 0;
    while steps < MAX_TOK && j < e fuel MAX_TOK {
        steps = steps + 1;
        if sf_isp(j, P_LB) || sf_isp(j, P_LP) || sf_isp(j, P_LS) {
            let m = sf_match(j);
            if m <= j {
                return SF_NONE;
            }
            j = m;
        } else if sf_iskw(j, S_IF) && sf_tk(j + 1) == TK_IDENT && sf_isp(j + 2, P_GE) {
            let n = sf_tv(j + 1);
            let lb = mm_body(j, e);
            if lb != SF_NONE && lb > j + 3 && mm_ereturn(lb) && (n == v || (v == SF_NONE && mm_res_inc(h, n))) {
                mm_arg(h, j + 3, lb, MM_WE);
                mm_rgl = sf_tl(j);
                return j;
            }
        }
        j = j + 1;
    }
    return SF_NONE;
}

// The "{" of the innermost block of h holding t, else SF_NONE.
fn mm_res_open(h: u64, t: u64) -> u64 {
    if h >= SF_FN {
        fail_at(1, 0);
    }
    let b = sf_bs[h];
    if t >= MAX_TOK || b == 0 || t <= b {
        return SF_NONE;
    }
    let j = t;
    let d = 0;
    while j > b fuel MAX_TOK {
        j = j - 1;
        if sf_isp(j, P_RB) {
            d = sf_sadd(d, 1);
        } else if sf_isp(j, P_LB) {
            if d == 0 {
                return j;
            }
            d = d - 1;
        }
    }
    return b;
}

// The capacity of the increment of counter c at t in h: 1 with its form
// in scratch MM_WE (its guard's line mm_rgl), else 0.
fn mm_res_cap(h: u64, t: u64, c: u64) -> u64 {
    if h >= SF_FN {
        fail_at(1, 0);
    }
    let b0 = sf_bs[h];
    if b0 >= MAX_TOK {
        return 0;
    }
    let lb = mm_res_open(h, t);
    if lb == SF_NONE || lb < 2 {
        return 0;
    }
    if sf_iskw(lb - 1, S_ELSE) && sf_isp(lb - 2, P_RB) {
        // a free list's else: "if E != 0 { ... } else { ... C = C + 1; }"
        let li = mm_res_open(h, lb - 2);
        if li != SF_NONE && li >= 4 && li < lb && sf_isp(li - 2, P_NE) && sf_tk(li - 1) == TK_NUM && sf_tv(li - 1) == 0 && sf_tk(li - 3) == TK_IDENT && sf_iskw(li - 4, S_IF) {
            let gi = mm_res_guard(h, b0 + 1, li - 4, SF_NONE);
            if gi != SF_NONE {
                return 1;
            }
        }
    }
    let g2 = mm_res_guard(h, lb + 1, t, c);
    return g2 != SF_NONE;
}

// Whether h names global g or calls a function that does.
fn mm_res_link(h: u64, g: u64) -> u64 {
    if h >= SF_FN {
        fail_at(1, 0);
    }
    let t = sf_bs[h];
    let e = sf_be[h];
    if t == 0 || e > MAX_TOK - 2 {
        return 0;
    }
    while t < e fuel MAX_TOK {
        if sf_tk(t) == TK_IDENT && sf_tv(t) == g {
            return 1;
        }
        if sf_tk(t) == TK_IDENT && sf_isp(t + 1, P_LP) && sf_user(sf_tv(t)) {
            let a = sf_fn_of(sf_tv(t));
            if a >= SF_FN {
                fail_at(1, 0);
            }
            let u = sf_bs[a];
            let ue = sf_be[a];
            if u != 0 && ue <= MAX_TOK - 2 {
                while u < ue fuel MAX_TOK {
                    if sf_tk(u) == TK_IDENT && sf_tv(u) == g {
                        return 1;
                    }
                    u = u + 1;
                }
            }
        }
        t = t + 1;
    }
    return 0;
}

// Counter c of claim i (mapping global g): 1 with its capacity's form in
// claim i's scratch, else 0 (mm_rbad: where it failed).
fn mm_res_counter(i: u64, c: u64, g: u64) -> u64 {
    let b = mm_wb(MM_WRC + i);
    let n = 0;
    let link = 0;
    let f = 0;
    while f < n_fl && f < SF_FN fuel SF_FN {
        let t = sf_bs[f];
        let e = sf_be[f];
        if t != 0 && e <= MAX_TOK - 8 {
            while t < e fuel MAX_TOK {
                if t > 0 && sf_tk(t) == TK_IDENT && sf_tv(t) == c && sf_isp(t + 1, P_EQ) && !sf_isp(t - 1, P_DOT) {
                    if mm_haslet(f, c) {
                        mm_rbad = t + 1;
                        return 0;
                    }
                    if !(sf_tk(t + 2) == TK_IDENT && sf_tv(t + 2) == c && sf_isp(t + 3, P_PLUS) && sf_tk(t + 4) == TK_NUM && sf_tv(t + 4) == 1 && sf_isp(t + 5, P_SEMI)) {
                        mm_rbad = t + 1;
                        return 0;
                    }
                    if mm_res_cap(f, t, c) == 0 {
                        mm_rbad = t + 1;
                        return 0;
                    }
                    if mm_isc(mm_wb(MM_WE)) && mm_rcgl[i] == 0 {
                        // held by a constant: the line the claim fails on
                        mm_rcgl[i] = mm_rgl;
                    }
                    mm_maxin(b, mm_wb(MM_WE));
                    n = sf_sadd(n, 1);
                    if mm_res_link(f, g) {
                        link = 1;
                    }
                }
                t = t + 1;
            }
        }
        f = f + 1;
    }
    if n == 0 || link == 0 {
        mm_rbad = mm_rct[i] + 1;
        return 0;
    }
    return 1;
}

// Claim i before the walk: 1 when it holds (its resident form in its
// scratch), else 214 where it fails.
fn mm_res_one(i: u64) -> u64 {
    if i >= MM_RC || i >= MM_W - MM_WRC {
        fail_at(1, 0);
    }
    let line = sf_tl(mm_rct[i]);
    let g = mm_rcg[i];
    if g >= SYM_CAP {
        fail_at(1, 0);
    }
    // a global array (in the data segment, counted whole) or a global
    // holding a mapping (one assignment, a call)
    let ty = gv_ty[g];
    if ty >= MAX_TY {
        fail_at(1, 0);
    }
    let arr = ty_kind[ty] == TYK_ARR || ty_kind[ty] == TYK_ARRN;
    mm_rca[i] = arr;
    if arr {
        mm_rcm[i] = 0;
    } else {
        let ga = mm_gsa[g];
        if ga < 2 || ga == SF_NONE || ga > MAX_TOK - 1 || sf_tk(ga - 1) != TK_IDENT || !sf_isp(ga, P_LP) {
            sf_viol(214, line);
            return 0;
        }
        mm_rcm[i] = ga;
    }
    let c = sf_ts(mm_rct[i]);
    let b = mm_wb(MM_WRC + i);
    mm_zero(b);
    mm_rcgl[i] = 0;
    let k = mm_inp[c];
    if k != 0 {
        mm_put(b, k, MM_ONE);
    } else {
        mm_rbad = 0;
        if gv_def[c] == 0 || mm_res_counter(i, c, g) == 0 {
            if mm_rbad > 0 && mm_rbad <= MAX_TOK {
                line = sf_tl(mm_rbad - 1);
            }
            sf_viol(214, line);
            return 0;
        }
        if mm_isc(b) {
            if mm_rcgl[i] != 0 {
                line = mm_rcgl[i];
            }
            sf_viol(214, line);
            return 0;
        }
    }
    let r = mm_wb(MM_WE);
    mm_zero(r);
    mm_addk(r, b, mm_rck[i]);
    mm_put(r, 0, sf_sadd(mm_at(r, 0), sf_sadd(mm_rcw[i], 4095)));
    mm_copy(b, r);
    mm_rcok[i] = 1;
    if arr {
        // its bytes come out of the data segment, its resident form in
        let sz = ty_size(ty);
        mm_rcs[i] = sz;
        mm_rda = sf_sadd(mm_rda, sz);
        let v = mm_num(b, SF_NONE);
        if v > sz {
            v = sz;
        }
        mm_rcv[i] = v;
        mm_addk(mm_wb(MM_WRX), b, 1);
    }
    return 1;
}

// Before the walk (after mm_prep and the scratch zeroed).
fn mm_res_prep() -> u64 {
    mm_rsub = 0;
    mm_rda = 0;
    let i = 0;
    while i < mm_nrc && i < MM_RC fuel MM_RC {
        mm_rcok[i] = 0;
        mm_rcs[i] = 0;
        mm_rcv[i] = 0;
        mm_res_one(i);
        i = i + 1;
    }
    return 0;
}

// mm_take's once site at t (anonymous mappings c, m times): a claimed
// mapping's bytes come out of the resident bound and its resident form
// goes in.
fn mm_res_take(t: u64, c: u64, m: u64) -> u64 {
    let i = 0;
    while i < mm_nrc && i < MM_RC fuel MM_RC {
        if mm_rcok[i] == 1 && mm_rcm[i] == t + 1 && mm_isc(c) && i < MM_W - MM_WRC {
            let s = sf_smul(mm_at(c, 0), m);
            mm_rcs[i] = sf_sadd(mm_rcs[i], s);
            mm_rsub = sf_sadd(mm_rsub, s);
            mm_addk(mm_wb(MM_WRX), mm_wb(MM_WRC + i), m);
            let v = sf_smul(mm_num(mm_wb(MM_WRC + i), SF_NONE), m);
            if v > s {
                v = s;
            }
            mm_rcv[i] = sf_sadd(mm_rcv[i], v);
        }
        i = i + 1;
    }
    return 0;
}

// After the totals: the resident bound (the mapped one when nothing is
// claimed); 214 for a claim whose mapping was not counted once.
fn mm_res_fin() -> u64 {
    mm_rtot = mm_tot;
    mm_rmaps = mm_maps;
    if mm_nrc == 0 {
        return 0;
    }
    let rt = mm_wb(MM_WRT);
    mm_copy(rt, mm_wb(MM_WT + 1));
    let c0 = mm_at(rt, 0);
    if c0 < SF_INF && c0 >= mm_rsub {
        mm_put(rt, 0, c0 - mm_rsub);
    }
    mm_addk(rt, mm_wb(MM_WRX), 1);
    let i = 0;
    let add = 0;
    while i < mm_nrc && i < MM_RC fuel MM_RC {
        if mm_rcok[i] == 1 && mm_rcs[i] == 0 {
            sf_viol(214, sf_tl(mm_rct[i]));
        }
        add = sf_sadd(add, mm_rcv[i]);
        i = i + 1;
    }
    if mm_maps < SF_INF && mm_maps >= mm_rsub && data_size >= mm_rda {
        mm_rmaps = sf_sadd(mm_maps - mm_rsub, add);
        let tot = sf_sadd(data_size - mm_rda, asm_len);
        tot = sf_sadd(tot, MM_STACK);
        tot = sf_sadd(tot, mm_arena);
        mm_rtot = sf_sadd(tot, mm_rmaps);
    }
    return 0;
}

// mem0's lines: "mem resident B maps M", its form when it names an input,
// and per claim "mem fill G line L mapped S resident R by C [cap line L]".
fn mm_res_report() -> u64 {
    if mm_nrc == 0 {
        return 0;
    }
    mm_rputw(0);
    mm_putv(mm_rtot);
    mm_putw(5);
    mm_putv(mm_rmaps);
    if mm_rda != 0 && data_size >= mm_rda {
        // the data segment without the claimed arrays (they are in maps)
        mm_putw(1);
        mm_putv(data_size - mm_rda);
    }
    put('\n');
    if mm_isc(mm_wb(MM_WRT)) == 0 {
        mm_rputw(1);
        mm_putform(mm_wb(MM_WRT));
        put('\n');
    }
    let i = 0;
    while i < mm_nrc && i < MM_RC fuel MM_RC {
        mm_rputw(2);
        sf_put_name(mm_rcg[i]);
        mm_rputw(3);
        put_num(sf_tl(mm_rct[i]));
        mm_rputw(4);
        mm_putv(mm_rcs[i]);
        mm_rputw(5);
        if mm_rcok[i] == 1 && mm_rcs[i] != 0 {
            mm_putv(mm_rcv[i]);
        } else {
            mm_putw(7);
        }
        mm_rputw(6);
        sf_put_name(sf_ts(mm_rct[i]));
        if mm_rcgl[i] != 0 {
            mm_rputw(7);
            put_num(mm_rcgl[i]);
        }
        if mm_rcok[i] == 1 && i < MM_W - MM_WRC {
            mm_rputw(8);
            mm_putform(mm_wb(MM_WRC + i));
        }
        put('\n');
        i = i + 1;
    }
    return 0;
}
@halts("the compiler: a bad program or a full table stops it with its error code");

// ---- the process tree ----
//
// A memory cgroup charges the whole process tree: main's process and every
// child it forks, each child's pages its own allocations plus the pages of
// its parent's it writes (copy-on-write). tlc mem0's "mem tree" lines bound
// the tree: the parent's resident bound ("mem resident", else "mem bound")
// plus, per forked child main reaches ("mem child"), how many of it the
// tree can hold times its process's private pages. The count is the calls
// of the forking function in the whole tree (mm_tm: over the call graph,
// callers first, times the loops around each call, a cycle that reaches a
// fork without one; a once region or first-use block counts once only in a
// function no child block reaches, since each process has its own flags)
// times the loops around the fork. A child's private pages: its block's
// own allocations, the stack, the arena (at most its mapping), the data
// segment and the parent's private anonymous mappings, which bound what it
// can write of the parent's; MAP_SHARED mappings (shared memory, memfds)
// are counted once, in the parent (mm_tpriv walks the program again with
// them out). What leaves the tree without a bound, named by "mem tree why":
// a child block that can leave (fall out, return or break out of it: the
// child then runs the parent's code after it, its forks included), a fork
// with no child block ("X = F(...); if X == 0 {"), and a fork with no
// bound on its count. A fork through a @trusted syscall6 whose number is no
// const is not seen (trusted_sys).
//
//     mem tree T parent P children N causes K
//     mem tree cow data D stack S maps M largest G B ...
//     mem tree cow form maps C + K * input ...   (the private maps' form)
//     mem tree child line L fn F x N arena A maps M each E
//     mem tree why line L fn F leaves|count|fork
//     mem tree form C + K * input ...            (the whole tree's form)
var mm_pv: u64;                  // 1: the private walk (MAP_SHARED out)
var mm_tm: [u64; SF_FN];         // a function's calls in the whole tree
var mm_tdn: [u8; SF_FN];         // walked in this round (mode 2)
var mm_tinf: [u8; SF_FN];        // reached by a call back up the order: no count
var mm_fkr: [u8; SF_FN];         // it reaches a fork
var mm_fkp: [u64; SF_FN];        // a wrapper whose forks test parameter p - 1
var mm_fkm: [u64; SF_FN];        // the numbers those tests take (bit nr - 56)
var mm_fkd: [u8; SF_FN];         // it forks outside a child block of its own: its callers' call is the fork
var mm_fkx: [u8; SF_FN];         // and it also calls what reaches a fork
var mm_tch: [u8; SF_FN];         // a child block reaches it
var mm_shd: [u8; SF_FN];         // it maps MAP_SHARED, or (mm_tpriv) calls what does
var mm_hwo: [u8; SF_FN];         // it adds to the once forms
var mm_cm: [u64; MM_NC];         // a child's count in the tree
var mm_ct: [u64; MM_NC];         // the fork call's token
var mm_coa: [u64; MM_NC];        // a child's own arena bytes (numeric)
var mm_com: [u64; MM_NC];        // and mappings
const MM_NU = 32;
var mm_ut: [u64; MM_NU];         // a cause's token
var mm_uk: [u64; MM_NU];         // 1 leaves, 2 count, 3 fork
var mm_uf: [u64; MM_NU];         // its function
var mm_nu: u64;
var mm_nu2: u64;                 // causes, counted past MM_NU
var mm_fjk: u64;
const MM_WTP = 96;               // scratch: the private maps' total form
const MM_WTS = 97;               // the parent's whole form
const MM_WTB = 98;               // the tree's form
const MM_WTC = 99;               // a child's process form
const MM_WTO = 226;              // the once forms' mappings, as pass one counted them
var mm_ttx: [u8; 224] = "mem tree \0 parent \0 children \0 causes \0mem tree cow data \0 stack \0 maps \0 largest\0mem tree cow form maps \0mem tree child line \0 fn \0 x \0 arena \0 each \0mem tree why line \0 leaves\0 count\0 fork\0mem tree form \0mem t \0";

@total fn mm_tputw(w: u64) -> u64 {
    let i = 0;
    let k = 0;
    while k < w && i < 224 fuel 224 {
        if mm_ttx[i] == 0 {
            k = k + 1;
        }
        i = i + 1;
    }
    while i < 224 && mm_ttx[i] != 0 fuel 224 {
        put(mm_ttx[i]);
        i = i + 1;
    }
    return 0;
}

// Whether the direct fork at t is "return syscall6(...)": the function
// hands the fork's value to its caller, whose call is the fork.
@total fn mm_fkret(t: u64) -> u64 {
    if t == 0 || t >= MAX_TOK {
        return 0;
    }
    return sf_iskw(t - 1, S_RETURN);
}

// The parameter of f, + 1, that an "if P == K {" or "if P == K && ... {"
// (no "||" in it) around token t tests, P never assigned in f (mm_fjk:
// K), or 0.
fn mm_fkif(f: u64, t: u64) -> u64 {
    if f >= SF_FN {
        fail_at(1, 0);
    }
    let i = sf_bs[f];
    let e = sf_be[f];
    if i == 0 || e > MAX_TOK - 6 || t >= e {
        return 0;
    }
    while i < t fuel MAX_TOK {
        if sf_iskw(i, S_IF) && sf_tk(i + 1) == TK_IDENT && sf_isp(i + 2, P_EQEQ) && sf_tk(i + 3) == TK_NUM && (sf_isp(i + 4, P_LB) || sf_isp(i + 4, P_ANDAND)) {
            let lb = mm_body(i, e);
            if lb != SF_NONE && lb < t && t < sf_match(lb) {
                let p = sf_tv(i + 1);
                let j = ic_lin_pidx(ic_lin_ft(f), p);
                let ok = j != SF_NONE && j < IC_NP;
                let q = i + 4;
                while ok && q < lb fuel MAX_TOK {
                    if sf_isp(q, P_OROR) {
                        ok = 0;
                    }
                    q = q + 1;
                }
                let a = sf_bs[f];
                while ok && a < e fuel MAX_TOK {
                    if sf_tk(a) == TK_IDENT && sf_tv(a) == p && sf_isp(a + 1, P_EQ) {
                        ok = 0;
                    }
                    a = a + 1;
                }
                if ok && j < IC_NP {
                    mm_fjk = sf_tv(i + 3);
                    return j + 1;
                }
            }
        }
        i = i + 1;
    }
    return 0;
}

// mm_fkp and mm_fkm: a wrapper whose every fork is "return syscall6(...)"
// under an "if P == K" on one parameter (K from 56 to 58: a call passing
// another literal there does not fork); mm_fkr: what reaches a fork.
fn mm_fkprep() -> u64 {
    let i = 0;
    while i < n_fl && i < SF_FN fuel SF_FN {
        mm_fkr[i] = mm_forkf[i];
        mm_fkp[i] = 0;
        mm_fkm[i] = 0;
        mm_fkd[i] = 0;
        mm_fkx[i] = 0;
        let t = sf_bs[i];
        let e = sf_be[i];
        if mm_forkf[i] != 0 && t != 0 && e <= MAX_TOK - 2 {
            let p = 0;
            let ok = 1;
            let m = 0;
            let nf = 0;
            while t < e fuel MAX_TOK {
                if t > 0 && sf_tk(t) == TK_IDENT && sf_tv(t) == S_SYSCALL6 && sf_isp(t + 1, P_LP) && mm_isalloc(i, t) == 2 {
                    // a fork whose child runs on in i (no child block, or
                    // one that can leave) hands it to i's callers, when it is
                    // i's one fork and outside its loops
                    let lb = mm_child_at(i, t);
                    if lb == SF_NONE || mm_cleave(i, lb, mm_che) {
                        mm_fkd[i] = 1;
                        if mm_inloop(i, t) {
                            mm_fkx[i] = 1;
                        }
                    }
                    nf = sf_sadd(nf, 1);
                    let j = 0;
                    if mm_fkret(t) {
                        j = mm_fkif(i, t);
                    }
                    if j == 0 || (p != 0 && j != p) || mm_fjk < 56 || mm_fjk > 58 {
                        ok = 0;
                    } else {
                        p = j;
                        m = m | (1 << (mm_fjk - 56));
                    }
                }
                t = t + 1;
            }
            if ok && p != 0 {
                mm_fkp[i] = p;
                mm_fkm[i] = m;
            }
            if mm_fkd[i] != 0 && nf > 1 {
                mm_fkx[i] = 1;
            }
        }
        i = i + 1;
    }
    let ch = 1;
    let it = 0;
    while ch && it < SF_FN fuel SF_FN {
        ch = 0;
        it = it + 1;
        let k = 0;
        while k < sf_nord && k < SF_FN fuel SF_FN {
            let x = sf_ord[k];
            if x >= SF_FN {
                fail_at(1, 0);
            }
            if mm_fkr[x] == 0 {
                let a = sf_ef[x];
                let ee = sf_eend(x);
                while a < ee && mm_fkr[x] == 0 fuel SF_MAXE {
                    let y = sf_edge[a];
                    if y >= SF_FN {
                        fail_at(1, 0);
                    }
                    if mm_fkr[y] != 0 {
                        mm_fkr[x] = 1;
                        ch = 1;
                    }
                    a = a + 1;
                }
            }
            k = k + 1;
        }
    }
    // a wrapper that also calls what reaches a fork: its child would run
    // those calls too, uncounted
    let x = 0;
    while x < n_fl && x < SF_FN fuel SF_FN {
        if mm_fkd[x] != 0 {
            let a = sf_ef[x];
            let ee = sf_eend(x);
            while a < ee fuel SF_MAXE {
                let y = sf_edge[a];
                if y >= SF_FN {
                    fail_at(1, 0);
                }
                if mm_fkr[y] != 0 {
                    mm_fkx[x] = 1;
                }
                a = a + 1;
            }
        }
        x = x + 1;
    }
    return 0;
}

// mm_tch: what the child blocks of the children main reaches call, and
// what that reaches (sf_stk as the queue).
fn mm_tchprep() -> u64 {
    let i = 0;
    while i < n_fl && i < SF_FN fuel SF_FN {
        mm_tch[i] = 0;
        i = i + 1;
    }
    let nq = 0;
    let c = 0;
    while c < mm_nch && c < MM_NC fuel MM_NC {
        let f = mm_cf[c];
        if f < SF_FN && mm_rm[f] != 0 {
            let t = mm_cb[c];
            let e = mm_ce[c];
            if e > MAX_TOK - 2 {
                fail_at(1, 0);
            }
            while t < e fuel MAX_TOK {
                if t > 0 && sf_tk(t) == TK_IDENT && sf_isp(t + 1, P_LP) && !sf_isp(t - 1, P_DOT) && sf_user(sf_tv(t)) {
                    let g = sf_fn_of(sf_tv(t));
                    if g >= SF_FN {
                        fail_at(1, 0);
                    }
                    if mm_tch[g] == 0 {
                        mm_tch[g] = 1;
                        if nq >= SF_FN {
                            fail_at(1, 0);
                        }
                        sf_stk[nq] = g;
                        nq = nq + 1;
                    }
                }
                t = t + 1;
            }
        }
        c = c + 1;
    }
    let h = 0;
    while h < nq && h < SF_FN fuel SF_FN {
        let x = sf_stk[h];
        h = h + 1;
        if x >= SF_FN {
            fail_at(1, 0);
        }
        let a = sf_ef[x];
        let ee = sf_eend(x);
        while a < ee fuel SF_MAXE {
            let y = sf_edge[a];
            if y >= SF_FN {
                fail_at(1, 0);
            }
            if mm_tch[y] == 0 {
                mm_tch[y] = 1;
                if nq >= SF_FN {
                    fail_at(1, 0);
                }
                sf_stk[nq] = y;
                nq = nq + 1;
            }
            a = a + 1;
        }
    }
    return 0;
}

// A cause that leaves the tree without a bound: kind k at token t in f.
@total fn mm_tcause(t: u64, f: u64, k: u64) -> u64 {
    mm_nu2 = sf_sadd(mm_nu2, 1);
    let n = mm_nu;
    if n >= MM_NU {
        return 0;
    }
    mm_ut[n] = t;
    mm_uk[n] = k;
    mm_uf[n] = f;
    mm_nu = n + 1;
    return 0;
}

// Mode 2 (mm_tmul), the call or fork at t in f: the callee's calls in the
// tree, and a fork's count (its child's, or a cause). io: t is in a once
// region (loops from ol), gd: in a first-use block (from gl), ll: the loop
// depth of a block that runs once per call.
fn mm_tcall(f: u64, t: u64, io: u64, gd: u64, gl: u64, ol: u64, ll: u64) -> u64 {
    if f >= SF_FN || t >= MAX_TOK - 1 {
        fail_at(1, 0);
    }
    let n = sf_tv(t);
    let g = SF_NONE;
    let fk = 0;
    let dk = 0;
    if n == S_SYSCALL6 {
        if mm_isalloc(f, t) != 2 {
            return 0;
        }
        // a fork whose child runs on in f (no child block, or one that can
        // leave) hands it to the callers (their call is the fork), unless f
        // forks again after it (mm_fkx): a cause
        let lb = mm_child_at(f, t);
        if lb != SF_NONE && mm_cleave(f, lb, mm_che) == 0 {
            fk = 1;
        } else if mm_fkx[f] != 0 {
            dk = 3;
            if lb != SF_NONE {
                dk = 1;
            }
        }
    } else if sf_user(n) {
        g = sf_fn_of(n);
        if g >= SF_FN {
            fail_at(1, 0);
        }
        if mm_fkr[g] == 0 {
            return 0;
        }
        // (a wrapper that forks again after it is a cause of its own)
        if mm_fkd[g] != 0 && mm_fkx[g] == 0 {
            fk = 1;
            let p = mm_fkp[g];
            if p != 0 {
                let v = mm_argc(f, t + 1, p - 1, 0);
                if v != SF_NONE && (v < 56 || v > 58 || ((mm_fkm[g] >> (v - 56)) & 1) == 0) {
                    fk = 0;
                }
            }
        }
    } else {
        return 0;
    }
    let c = mm_tm[f];
    if (io || gd) && mm_tch[f] == 0 {
        c = 1;
        if io {
            mm_trips(ol);
        } else {
            mm_trips(gl);
        }
    } else {
        mm_trips(ll);
    }
    let tn = mm_tn;
    if mm_tp != 0 {
        tn = SF_INF;
    }
    let m = sf_smul(c, tn);
    if g < SF_FN {
        if mm_tdn[g] != 0 {
            mm_tinf[g] = 1;
        }
        mm_tm[g] = sf_sadd(mm_tm[g], m);
    }
    if dk != 0 && m != 0 {
        mm_tcause(t, f, dk);
        return 0;
    }
    if fk == 0 || m == 0 {
        return 0;
    }
    let lb = mm_child_at(f, t);
    let ch = 0;
    while lb != SF_NONE && ch < mm_nch && ch < MM_NC fuel MM_NC {
        if mm_cb[ch] == lb {
            mm_cm[ch] = sf_sadd(mm_cm[ch], m);
            return 0;
        }
        ch = ch + 1;
    }
    mm_tcause(t, f, 3);
    return 0;
}

// mm_tm and mm_cm: two rounds over the functions that reach a fork, callers
// first; a call back up the order (a cycle) marks its callee, which the
// second round takes as unbounded, and with it all it reaches.
fn mm_tmul() -> u64 {
    mm_fkprep();
    mm_tchprep();
    let i = 0;
    while i < n_fl && i < SF_FN fuel SF_FN {
        mm_tinf[i] = 0;
        i = i + 1;
    }
    let rd = 0;
    while rd < 2 fuel 2 {
        let j = 0;
        while j < n_fl && j < SF_FN fuel SF_FN {
            mm_tm[j] = 0;
            mm_tdn[j] = 0;
            j = j + 1;
        }
        let c = 0;
        while c < MM_NC fuel MM_NC {
            mm_cm[c] = 0;
            c = c + 1;
        }
        mm_nu = 0;
        mm_nu2 = 0;
        mm_tm[mm_main] = 1;
        mm_mode = 2;
        let r = sf_nord;
        if r > SF_FN {
            fail_at(1, 0);
        }
        while r > 0 fuel SF_FN {
            r = r - 1;
            let x = sf_ord[r];
            if x >= SF_FN {
                fail_at(1, 0);
            }
            if mm_rm[x] != 0 && mm_fkr[x] != 0 {
                if mm_tinf[x] != 0 {
                    mm_tm[x] = SF_INF;
                }
                mm_tdn[x] = 1;
                if mm_tm[x] != 0 {
                    mm_fn(x);
                }
                if mm_verb != 0 && rd == 1 {
                    // tlc mem0 v: "mem t FN N [cycle]", the calls in the tree
                    mm_tputw(19);
                    sf_put_name(sf_fs(x));
                    put(' ');
                    mm_putv(mm_tm[x]);
                    if mm_tinf[x] != 0 {
                        mm_putw(26);
                    }
                    put('
');
                }
            }
        }
        rd = rd + 1;
    }
    mm_mode = 0;
    return 0;
}

// Whether the call at t never returns: exit(...), syscall6(60 or 231,
// ...), or a function cost.tl proves never returns (ic_nr_call), followed
// by ";".
fn mm_nrcall(f: u64, t: u64) -> u64 {
    if t >= MAX_TOK - 2 || sf_tk(t) != TK_IDENT || !sf_isp(t + 1, P_LP) {
        return 0;
    }
    if ic_nr_call(t) || cy_dies_at(t) {
        return 1;
    }
    if sf_tv(t) != S_SYSCALL6 {
        return 0;
    }
    let m = sf_match(t + 1);
    if m >= MAX_TOK - 1 || !sf_isp(m + 1, P_SEMI) {
        return 0;
    }
    let nr = mm_argc(f, t + 1, 0, 0);
    return nr == 60 || nr == 231;
}

// Whether the statement before the one at j (after lb) is a call that never
// returns.
fn mm_nrprev(f: u64, j: u64, lb: u64) -> u64 {
    if j < 2 || j <= lb + 1 || j >= MAX_TOK || !sf_isp(j - 1, P_SEMI) {
        return 0;
    }
    let k = j - 2;
    let n = 0;
    while k > lb && n < 4096 fuel 4096 {
        n = n + 1;
        if sf_isp(k, P_SEMI) || sf_isp(k, P_LB) || sf_isp(k, P_RB) {
            return mm_nrcall(f, k + 1);
        }
        k = k - 1;
    }
    return 0;
}

// Whether token t of f is inside one of f's loops.
fn mm_inloop(f: u64, t: u64) -> u64 {
    if f >= SF_FN {
        fail_at(1, 0);
    }
    let i = sf_bs[f];
    let e = sf_be[f];
    if i == 0 || e > MAX_TOK - 2 {
        return 1;
    }
    while i < t && i < e fuel MAX_TOK {
        if sf_iskw(i, S_WHILE) {
            let lb = mm_body(i, e);
            if lb != SF_NONE && lb < t && t < sf_match(lb) {
                return 1;
            }
        }
        i = i + 1;
    }
    return 0;
}

// Whether the child block lb (its "{") in f can leave: unless a top-level
// statement of it never returns (mm_nrcall, or "return" of such a call)
// and no "return" before it (but "return" of such a call), and no "break"
// or "continue" outside a loop of the block's own, leaves it.
var mm_cle: [u64; MM_LD];
fn mm_cleave(f: u64, lb: u64, rb: u64) -> u64 {
    if lb >= MAX_TOK - 1 || rb <= lb + 1 || rb >= MAX_TOK {
        return 1;
    }
    // a block "{ ... }", or (mm_child_at's parent-returns form) the rest
    // of the block holding the fork, from lb to the "}" at rb
    let j = lb;
    if sf_isp(lb, P_LB) && sf_match(lb) == rb {
        j = lb + 1;
    }
    let d = 0;
    let st = 1;
    let nl = 0;
    while j < rb fuel MAX_TOK {
        while nl > 0 && nl <= MM_LD && mm_cle[nl - 1] < j fuel MM_LD {
            nl = nl - 1;
        }
        if sf_iskw(j, S_WHILE) {
            let b = mm_body(j, rb);
            if b == SF_NONE || nl >= MM_LD {
                return 1;
            }
            mm_cle[nl] = sf_match(b);
            nl = nl + 1;
        }
        if (sf_iskw(j, S_BREAK) || sf_iskw(j, S_CONTINUE)) && nl == 0 {
            return 1;
        }
        if sf_iskw(j, S_RETURN) {
            // main's return ends the process; a return right after a call
            // that never returns is not reached
            if f != mm_main && mm_nrcall(f, j + 1) == 0 && mm_nrprev(f, j, lb) == 0 {
                return 1;
            }
            if d == 0 {
                return 0;
            }
        } else if st != 0 && d == 0 && mm_nrcall(f, j) != 0 {
            return 0;
        }
        st = 0;
        if sf_isp(j, P_LB) {
            d = sf_sadd(d, 1);
        } else if sf_isp(j, P_RB) {
            if d > 0 {
                d = d - 1;
            }
            st = d == 0;
        } else if sf_isp(j, P_SEMI) {
            st = d == 0;
        }
        j = j + 1;
    }
    return 1;
}

// The private walk: every function's forms again, MAP_SHARED mappings out
// (mm_site counts them as files), into MM_WTP: main's private anonymous
// mappings, the bound on what a child can write of its parent's. Only the
// forms change: children, claims and counters stay pass one's.
fn mm_tpriv() -> u64 {
    let s0 = mm_nsite;
    let s1 = mm_ntsys;
    let s2 = mm_nc2;
    let s3 = mm_nfork;
    let u0 = mm_ub_once;
    let k = 0;
    while k < MM_K fuel MM_K {
        mm_zero(mm_wb(MM_WO + k));
        mm_zero(mm_wb(MM_WR + k));
        k = k + 1;
    }
    // what reaches a MAP_SHARED mapping: only those, what adds to the
    // once forms and main change (the rest keep pass one's forms)
    let ch = 1;
    let it = 0;
    while ch && it < SF_FN fuel SF_FN {
        ch = 0;
        it = it + 1;
        let q = 0;
        while q < sf_nord && q < SF_FN fuel SF_FN {
            let x = sf_ord[q];
            if x >= SF_FN {
                fail_at(1, 0);
            }
            if mm_shd[x] == 0 {
                let a = sf_ef[x];
                let ee = sf_eend(x);
                while a < ee && mm_shd[x] == 0 fuel SF_MAXE {
                    let y = sf_edge[a];
                    if y >= SF_FN {
                        fail_at(1, 0);
                    }
                    if mm_shd[y] != 0 {
                        mm_shd[x] = 1;
                        ch = 1;
                    }
                    a = a + 1;
                }
            }
            q = q + 1;
        }
    }
    let i = 0;
    while i < n_fl && i < SF_FN fuel SF_FN {
        if mm_shd[i] != 0 || mm_hwo[i] != 0 || i == mm_main {
            mm_st[i] = 0;
        }
        i = i + 1;
    }
    mm_pv = 1;
    mm_mode = 0;
    let q = 0;
    while q < sf_nord && q < SF_FN fuel SF_FN {
        let x = sf_ord[q];
        if x >= SF_FN {
            fail_at(1, 0);
        }
        if mm_st[x] == 0 {
            mm_fn(x);
        }
        q = q + 1;
    }
    mm_pv = 0;
    mm_nsite = s0;
    mm_ntsys = s1;
    mm_nc2 = s2;
    mm_nfork = s3;
    mm_ub_once = u0;
    let b = mm_wb(MM_WTP);
    mm_copy(b, mm_fb(mm_main, 1));
    mm_addk(b, mm_wb(MM_WO + 1), 1);
    mm_noparam(b, SF_NONE);
    mm_noparam(mm_wb(MM_WR + 1), SF_NONE);
    mm_addk(b, mm_wb(MM_WR + 1), 1);
    return 0;
}

// The data segment's largest globals, for the copy-on-write line.
// 1 when the global sym is an array whose @mem_fill claim holds: a child's
// copy of it is its resident form, not its size.
fn mm_tclaimed(sym: u64) -> u64 {
    let k = 0;
    while k < mm_nrc && k < MM_RC fuel MM_RC {
        if mm_rcg[k] == sym && mm_rca[k] != 0 && mm_rcok[k] == 1 {
            return 1;
        }
        k = k + 1;
    }
    return 0;
}

fn mm_tbig() -> u64 {
    let b1 = 0;
    let b2 = 0;
    let n = 0;
    while n < 3 fuel 3 {
        let best = MAX_VR;
        let bv = 0;
        let i = 0;
        while i < n_vr && i < MAX_VR fuel MAX_VR {
            let sz = ty_size(vr_ty[i]);
            if mm_tclaimed(vr_sym[i]) != 0 {
                sz = 0;
            }
            if sz > bv && i + 1 != b1 && i + 1 != b2 {
                best = i;
                bv = sz;
            }
            i = i + 1;
        }
        if best >= MAX_VR || bv < 1048576 {
            return 0;
        }
        if n == 0 {
            b1 = best + 1;
            mm_tputw(7);
        } else {
            b2 = best + 1;
        }
        put(' ');
        sf_put_name(vr_sym[best]);
        put(' ');
        put_num(bv);
        n = n + 1;
    }
    return 0;
}

// tlc mem0's tree lines (after mm_report; forms and the walk's scratch are
// pass one's until mm_tpriv).
fn mm_tree() -> u64 {
    if mm_on == 0 {
        return 0;
    }
    // the parent: its resident bound's form when it has claims
    let pb = mm_wb(MM_WTS);
    if mm_nrc > 0 {
        mm_copy(pb, mm_wb(MM_WRT));
    } else {
        mm_copy(pb, mm_wb(MM_WT + 1));
    }
    // the data segment: without the claimed arrays when the resident form
    // holds them (their resident forms are in its maps)
    let dsz = data_size;
    if mm_nrc > 0 && mm_rda != 0 && data_size >= mm_rda {
        dsz = data_size - mm_rda;
    }
    let fx = sf_sadd(dsz, asm_len);
    fx = sf_sadd(fx, MM_STACK);
    fx = sf_sadd(fx, mm_arena);
    mm_put(pb, 0, sf_sadd(mm_at(pb, 0), fx));
    // the children's own bytes, and what their fork's wrapper allocates
    let c = 0;
    while c < mm_nch && c < MM_NC fuel MM_NC {
        let f = mm_cf[c];
        mm_coa[c] = 0;
        mm_com[c] = 0;
        if f < SF_FN {
            let k = 0;
            while k < 2 fuel 2 {
                let b = mm_wb(MM_WTC);
                mm_zero(b);
                let v = 0;
                while v < MM_V fuel MM_V {
                    let x = mm_cxat(c, k, v);
                    if x >= 4800 {
                        fail_at(1, 0);
                    }
                    mm_put(b, v, mm_cx[x]);
                    v = v + 1;
                }
                mm_noparam(b, f);
                let o = mm_num(b, SF_NONE);
                let t = mm_ct[c];
                if t < MAX_TOK && sf_user(sf_tv(t)) {
                    let g = sf_fn_of(sf_tv(t));
                    if g >= SF_FN {
                        fail_at(1, 0);
                    }
                    o = sf_sadd(o, mm_num(mm_fb(g, k), g));
                }
                if k == 0 {
                    mm_coa[c] = o;
                } else {
                    mm_com[c] = o;
                }
                k = k + 1;
            }
        }
        c = c + 1;
    }
    // what runs once a process (the once forms: @once regions, first-use
    // blocks, transient mappings) runs again in a child that reaches it:
    // each child counts all of it when a child block reaches one
    let woa = mm_num(mm_wb(MM_WO), SF_NONE);
    mm_copy(mm_wb(MM_WTO), mm_wb(MM_WO + 1));
    mm_tmul();
    let ow = 0;
    let fi = 0;
    while fi < n_fl && fi < SF_FN fuel SF_FN {
        if mm_tch[fi] != 0 && mm_hwo[fi] != 0 {
            ow = 1;
        }
        fi = fi + 1;
    }
    if ow != 0 {
        c = 0;
        while c < mm_nch && c < MM_NC fuel MM_NC {
            mm_coa[c] = sf_sadd(mm_coa[c], woa);
            c = c + 1;
        }
    }
    // a child through a wrapper whose own fork's child runs on in it: that
    // child block's own bytes too
    c = 0;
    while c < mm_nch && c < MM_NC fuel MM_NC {
        let t = mm_ct[c];
        if t < MAX_TOK && sf_user(sf_tv(t)) {
            let g = sf_fn_of(sf_tv(t));
            if g >= SF_FN {
                fail_at(1, 0);
            }
            let c2 = 0;
            while mm_fkd[g] != 0 && c2 < mm_nch && c2 < MM_NC fuel MM_NC {
                if mm_cf[c2] == g && c2 != c {
                    mm_coa[c] = sf_sadd(mm_coa[c], mm_coa[c2]);
                    mm_com[c] = sf_sadd(mm_com[c], mm_com[c2]);
                }
                c2 = c2 + 1;
            }
        }
        c = c + 1;
    }
    mm_tpriv();
    let p = mm_wb(MM_WTP);
    if ow != 0 {
        // the once forms' mappings, shared ones too (a child maps its own)
        mm_addk(p, mm_wb(MM_WTO), 1);
    }
    let tb = mm_wb(MM_WTB);
    mm_copy(tb, pb);
    // a claimed global array (@mem_fill): a child writes only pages its
    // counter bounds, as the parent does (it runs the same code from the
    // counter's value at the fork), so its copy is the claim's resident
    // form, a private term, and the rest of the data segment is whole
    let ri = 0;
    while ri < mm_nrc && ri < MM_RC && ri < MM_W - MM_WRC fuel MM_RC {
        if mm_rca[ri] != 0 && mm_rcok[ri] == 1 {
            mm_addk(p, mm_wb(MM_WRC + ri), 1);
        }
        ri = ri + 1;
    }
    let cw = sf_sadd(dsz, MM_STACK);
    let nch = 0;
    c = 0;
    while c < mm_nch && c < MM_NC fuel MM_NC {
        let f = mm_cf[c];
        if f < SF_FN && mm_rm[f] != 0 && mm_cm[c] != 0 {
            if mm_cm[c] >= SF_INF {
                mm_tcause(mm_cb[c], f, 2);
            } else if mm_cleave(f, mm_cb[c], mm_ce[c]) {
                mm_tcause(mm_cb[c], f, 1);
            }
            let ec = mm_wb(MM_WTC);
            mm_copy(ec, p);
            let ar = sf_sadd(mm_arena, mm_coa[c]);
            if ar > T0_ARENA_SIZE {
                ar = T0_ARENA_SIZE;
            }
            let x = sf_sadd(cw, ar);
            x = sf_sadd(x, mm_com[c]);
            mm_put(ec, 0, sf_sadd(mm_at(ec, 0), x));
            mm_addk(tb, ec, mm_cm[c]);
            nch = sf_sadd(nch, mm_cm[c]);
        }
        c = c + 1;
    }
    if mm_nu2 != 0 {
        mm_put(tb, 0, SF_INF);
    }
    // the lines
    mm_tputw(0);
    mm_putv(mm_num(tb, SF_NONE));
    mm_tputw(1);
    mm_putv(mm_num(pb, SF_NONE));
    mm_tputw(2);
    mm_putv(nch);
    mm_tputw(3);
    put_num(mm_nu2);
    put('\n');
    if nch != 0 {
        mm_tputw(4);
        put_num(dsz);
        mm_tputw(5);
        put_num(MM_STACK);
        mm_tputw(6);
        mm_putv(mm_num(p, SF_NONE));
        mm_tbig();
        put('\n');
    }
    if nch != 0 && mm_isc(p) == 0 {
        mm_tputw(8);
        mm_putform(p);
        put('\n');
    }
    c = 0;
    while c < mm_nch && c < MM_NC fuel MM_NC {
        let f = mm_cf[c];
        if f < SF_FN && mm_rm[f] != 0 && mm_cm[c] != 0 {
            let ar = sf_sadd(mm_arena, mm_coa[c]);
            if ar > T0_ARENA_SIZE {
                ar = T0_ARENA_SIZE;
            }
            let ec = mm_wb(MM_WTC);
            mm_copy(ec, p);
            let x = sf_sadd(cw, ar);
            x = sf_sadd(x, mm_com[c]);
            mm_put(ec, 0, sf_sadd(mm_at(ec, 0), x));
            mm_tputw(9);
            let ct = mm_cb[c];
            if ct < MAX_TOK {
                put_num(sf_tl(ct));
            }
            mm_tputw(10);
            sf_put_name(sf_fs(f));
            mm_tputw(11);
            mm_putv(mm_cm[c]);
            mm_tputw(12);
            put_num(ar);
            mm_tputw(6);
            mm_putv(mm_com[c]);
            mm_tputw(13);
            mm_putv(mm_num(ec, SF_NONE));
            put('\n');
        }
        c = c + 1;
    }
    let u = 0;
    while u < mm_nu && u < MM_NU fuel MM_NU {
        mm_tputw(14);
        let ut = mm_ut[u];
        if ut < MAX_TOK {
            put_num(sf_tl(ut));
        }
        mm_tputw(10);
        let uf = mm_uf[u];
        if uf < SF_FN {
            sf_put_name(sf_fs(uf));
        }
        let uk = mm_uk[u];
        if uk >= 1 && uk <= 3 {
            mm_tputw(14 + uk);
        }
        put('\n');
        u = u + 1;
    }
    mm_tputw(18);
    mm_putform(tb);
    put('\n');
    return 0;
}


// ---- exclusive paths (mm_fn, mode 0): if/else arms, fallback chains and
// an attempt unmapped before its fallback ----
//
// What one call allocates along its paths, not their sum: an if with an
// else counts its larger arm (each slot the larger coefficient: with
// inputs nonnegative, a bound of either), each time it runs; a fallback
// chain, "if C1 { ATTEMPT } if p == 0 [&& ...] { ATTEMPT } ... if p == 0
// { LAST }" (consecutive statements, p a local), counts its largest arm:
// an arm but the last allocates once, and keeps its result in p (nonzero:
// the later arms do not run) or failed, nothing mapped ("p = A(...);", or
// "let q = A(...);" and "p = q;" under "if q < N {", "if slt(q, 0) == 0
// {" or "if F(q) == 0 {" with F's body "return r >= N;", N at least 2^64 -
// 4096: an errno); and a mapping "let x = MAP(...);" that "syscall6(11, x,
// n, ...)" unmaps whole in the same block (at its top level, or as the
// first statement of "if slt(x, 0) == 0 {"), outside loops: what follows
// the unmapping counts without it, the function's forms the larger of the
// two (store/state.tl st_mapat: its fixed-address attempt and the mmap
// fallback count as one mapping).
const MM_FR = 16;                // open frames
const MM_FA = 8;                 // a frame's arms
const MM_WF = 112;               // frame r: its start's forms (MM_WF + 6 r), its arms' largest (+ 3)
const MM_WFT = 208;              // scratch: an arm's forms
const MM_WUC = 211;              // the forms where the unmapping is
const MM_WUS = 214;              // the mappings "let x = MAP" (4, 3 forms each)
var mm_fra: [u64; 128];          // MM_FR * MM_FA: a frame's arms' last tokens
var mm_frn: [u64; MM_FR];
var mm_fri: [u64; MM_FR];
var mm_nfr: u64;
var mm_ux: [u64; 4];             // the mapping's local
var mm_uxt: [u64; 4];            // its site's token
var mm_nux: u64;
var mm_ucp: u64;                 // 1 + the unmapped mapping's index

// d = a - b, slot by slot (a >= b: b is a prefix of a's sums; no bound
// stays none).
@total fn mm_subin(d: u64, a: u64, b: u64) -> u64 {
    let k = 0;
    while k < MM_V fuel MM_V {
        let x = mm_at(a, k);
        let y = mm_at(b, k);
        if x >= SF_INF {
            mm_put(d, k, SF_INF);
        } else if x >= y {
            mm_put(d, k, x - y);
        } else {
            mm_put(d, k, 0);
        }
        k = k + 1;
    }
    return 0;
}

// The last token of the else (and else if) chain after the "}" at rb, or
// SF_NONE when no else follows.
fn mm_else_end(rb: u64, e: u64) -> u64 {
    let r = rb;
    let n = 0;
    while n < 64 fuel 64 {
        n = n + 1;
        if r >= MAX_TOK - 3 || r + 2 >= e || !sf_iskw(r + 1, S_ELSE) {
            if r == rb {
                return SF_NONE;
            }
            return r;
        }
        if sf_isp(r + 2, P_LB) {
            return sf_match(r + 2);
        }
        if !sf_iskw(r + 2, S_IF) {
            return SF_NONE;
        }
        let lb = mm_body(r + 2, e);
        if lb == SF_NONE {
            return SF_NONE;
        }
        r = sf_match(lb);
    }
    return SF_NONE;
}

// Whether the statement at t is "if p == 0 {" or "if p == 0 && ... {"
// (no "||" before its body) with no else after it.
fn mm_ifz(t: u64, e: u64, p: u64) -> u64 {
    if t >= MAX_TOK - 6 {
        return 0;
    }
    if t + 4 >= e || !sf_iskw(t, S_IF) || sf_tk(t + 1) != TK_IDENT || sf_tv(t + 1) != p || !sf_isp(t + 2, P_EQEQ) || sf_tk(t + 3) != TK_NUM || sf_tv(t + 3) != 0 {
        return 0;
    }
    if !sf_isp(t + 4, P_LB) && !sf_isp(t + 4, P_ANDAND) {
        return 0;
    }
    let lb = mm_body(t, e);
    if lb == SF_NONE || lb >= MAX_TOK - 1 {
        return 0;
    }
    let j = t + 4;
    while j < lb fuel MAX_TOK {
        if sf_isp(j, P_OROR) {
            return 0;
        }
        j = j + 1;
    }
    return mm_else_end(sf_match(lb), e) == SF_NONE;
}

// Whether the if at i tests q for a mapping that did not fail: "if q < N
// {", "if slt(q, 0) == 0 {" or "if F(q) == 0 {", F's body "return r >= N;"
// or "return r > N;" (N at least 2^64 - 4097).
fn mm_good(i: u64, q: u64) -> u64 {
    if i >= MAX_TOK - 12 || !sf_iskw(i, S_IF) {
        return 0;
    }
    if sf_tk(i + 1) == TK_IDENT && sf_tv(i + 1) == q && sf_isp(i + 2, P_LT) && sf_tk(i + 3) == TK_NUM && sf_tv(i + 3) >= 18446744073709547520 && sf_isp(i + 4, P_LB) {
        return 1;
    }
    if sf_tk(i + 1) == TK_IDENT && sf_tv(i + 1) == S_SLT && sf_isp(i + 2, P_LP) && sf_tk(i + 3) == TK_IDENT && sf_tv(i + 3) == q && sf_isp(i + 4, P_COMMA) && sf_tk(i + 5) == TK_NUM && sf_tv(i + 5) == 0 && sf_isp(i + 6, P_RP) && sf_isp(i + 7, P_EQEQ) && sf_tk(i + 8) == TK_NUM && sf_tv(i + 8) == 0 && sf_isp(i + 9, P_LB) {
        return 1;
    }
    if sf_tk(i + 1) == TK_IDENT && sf_user(sf_tv(i + 1)) && sf_isp(i + 2, P_LP) && sf_tk(i + 3) == TK_IDENT && sf_tv(i + 3) == q && sf_isp(i + 4, P_RP) && sf_isp(i + 5, P_EQEQ) && sf_tk(i + 6) == TK_NUM && sf_tv(i + 6) == 0 && sf_isp(i + 7, P_LB) {
        let g = sf_fn_of(sf_tv(i + 1));
        if g >= SF_FN {
            fail_at(1, 0);
        }
        let b = sf_bs[g];
        let e = sf_be[g];
        if b == 0 || e > MAX_TOK - 2 || e <= b {
            return 0;
        }
        // the body's tokens, past its "{": return r >= N ; (or >)
        let j = b;
        if sf_isp(j, P_LB) {
            j = j + 1;
        }
        if j + 5 > e || j >= MAX_TOK - 6 || !sf_iskw(j, S_RETURN) || sf_tk(j + 1) != TK_IDENT || sf_tk(j + 3) != TK_NUM || !sf_isp(j + 4, P_SEMI) {
            return 0;
        }
        if ic_lin_pidx(ic_lin_ft(g), sf_tv(j + 1)) == SF_NONE {
            return 0;
        }
        if sf_isp(j + 2, P_GE) && sf_tv(j + 3) >= 18446744073709547520 {
            return 1;
        }
        if sf_isp(j + 2, P_GT) && sf_tv(j + 3) >= 18446744073709547519 {
            return 1;
        }
    }
    return 0;
}

// Whether the arm [s, rb] of a fallback chain on p allocates once and
// keeps its result in p or failed: one allocation (an allocation
// intrinsic, or a call of what can allocate), one assignment to p, "p =
// A(...);" of it, or "let q = A(...);" and "p = q;" at the top level of an
// if that mm_good proves q did not fail.
fn mm_attempt(f: u64, s: u64, rb: u64, p: u64) -> u64 {
    if f >= SF_FN || rb >= MAX_TOK - 2 {
        return 0;
    }
    let a = SF_NONE;
    let pa = SF_NONE;
    let j = s;
    while j <= rb fuel MAX_TOK {
        if j > 0 && sf_tk(j) == TK_IDENT && sf_isp(j + 1, P_LP) && !sf_isp(j - 1, P_DOT) {
            let n = sf_tv(j);
            let al = 0;
            if sf_user(n) {
                let g = sf_fn_of(n);
                if g >= SF_FN {
                    fail_at(1, 0);
                }
                al = mm_may[g] != 0;
            } else {
                al = mm_isalloc(f, j) == 1;
            }
            if al {
                if a != SF_NONE {
                    return 0;
                }
                a = j;
            }
        }
        if j > 0 && sf_tk(j) == TK_IDENT && sf_tv(j) == p && sf_isp(j + 1, P_EQ) && !sf_isp(j - 1, P_DOT) {
            if pa != SF_NONE {
                return 0;
            }
            pa = j;
        }
        j = j + 1;
    }
    if a == SF_NONE || pa == SF_NONE || a < 3 || pa >= MAX_TOK - 4 {
        return 0;
    }
    if a == pa + 2 {
        return 1;
    }
    // let q = A(...); ... if GOOD(q) { ... p = q; ... }
    if !sf_isp(a - 1, P_EQ) || sf_tk(a - 2) != TK_IDENT || !sf_iskw(a - 3, S_LET) {
        return 0;
    }
    let q = sf_tv(a - 2);
    if mm_letdef(f, q) != a || sf_tk(pa + 2) != TK_IDENT || sf_tv(pa + 2) != q || !sf_isp(pa + 3, P_SEMI) {
        return 0;
    }
    // the if whose block holds p = q at its top level
    let i = s;
    while i < pa fuel MAX_TOK {
        if sf_iskw(i, S_IF) {
            let lb = mm_body(i, rb + 1);
            if lb != SF_NONE && lb < pa && pa < sf_match(lb) && mm_good(i, q) {
                let d = 0;
                let k = lb + 1;
                while k < pa fuel MAX_TOK {
                    if sf_isp(k, P_LB) {
                        d = sf_sadd(d, 1);
                    } else if sf_isp(k, P_RB) && d > 0 {
                        d = d - 1;
                    }
                    k = k + 1;
                }
                if d == 0 && (sf_isp(pa - 1, P_SEMI) || sf_isp(pa - 1, P_LB) || sf_isp(pa - 1, P_RB)) {
                    return 1;
                }
            }
        }
        i = i + 1;
    }
    return 0;
}

// Open a frame at the if at t in f (mode 0): an if with an else (arms: its
// block, the else chain) or a fallback chain (arms: its statements). 1
// when one opened.
fn mm_frame_open(f: u64, t: u64, e: u64) -> u64 {
    let r = mm_nfr;
    if f >= SF_FN || r >= MM_FR || !sf_iskw(t, S_IF) {
        return 0;
    }
    // a chain's later arm is its frame's, not a frame of its own
    if r > 0 {
        let q = r - 1;
        let i = mm_fri[q];
        if i > 0 && i < MM_FA {
            let x = q * MM_FA + i - 1;
            if x >= 128 {
                fail_at(1, 0);
            }
            if mm_fra[x] + 1 == t {
                return 0;
            }
        }
    }
    let lb = mm_body(t, e);
    if lb == SF_NONE {
        return 0;
    }
    let rb = sf_match(lb);
    let b = r * MM_FA;
    if b + MM_FA > 128 {
        fail_at(1, 0);
    }
    let ee = mm_else_end(rb, e);
    let n = 0;
    if ee != SF_NONE {
        mm_fra[b] = rb;
        mm_fra[b + 1] = ee;
        n = 2;
    } else if t > 0 && !sf_iskw(t - 1, S_ELSE) && rb < MAX_TOK - 6 && sf_iskw(rb + 1, S_IF) && sf_tk(rb + 2) == TK_IDENT {
        // a chain starts at a statement, not at an else's if (its next
        // statement would follow the whole if, both of its paths)
        let p = sf_tv(rb + 2);
        if !mm_ifz(rb + 1, e, p) || !mm_haslet(f, p) || !mm_attempt(f, t, rb, p) {
            return 0;
        }
        mm_fra[b] = rb;
        n = 1;
        let s = rb + 1;
        let go = 1;
        while go && n < MM_FA fuel MM_FA {
            let l2 = mm_body(s, e);
            if l2 == SF_NONE {
                return 0;
            }
            let r2 = sf_match(l2);
            mm_fra[b + n] = r2;
            n = n + 1;
            go = 0;
            if r2 < MAX_TOK - 6 && mm_ifz(r2 + 1, e, p) && mm_attempt(f, s, r2, p) {
                s = r2 + 1;
                go = 1;
            }
        }
    } else {
        return 0;
    }
    mm_frn[r] = n;
    mm_fri[r] = 0;
    let k = 0;
    while k < MM_K fuel MM_K {
        mm_copy(mm_wb(MM_WF + 6 * r + k), mm_fb(f, k));
        mm_zero(mm_wb(MM_WF + 6 * r + 3 + k));
        k = k + 1;
    }
    mm_nfr = r + 1;
    return 1;
}

// Close the arms that ended before token t (all, at the function's end:
// t SF_INF): an arm's forms into its frame's largest, the function's back
// to the frame's start; after the last, the start plus the largest.
fn mm_frame_close(f: u64, t: u64) -> u64 {
    if f >= SF_FN {
        fail_at(1, 0);
    }
    let n = 0;
    while mm_nfr > 0 && n < 256 fuel 256 {
        n = n + 1;
        let r = mm_nfr - 1;
        if r >= MM_FR {
            fail_at(1, 0);
        }
        let i = mm_fri[r];
        if i >= MM_FA {
            fail_at(1, 0);
        }
        let x = r * MM_FA + i;
        if x >= 128 {
            fail_at(1, 0);
        }
        if mm_fra[x] >= t {
            return 0;
        }
        let k = 0;
        while k < MM_K fuel MM_K {
            let s0 = mm_wb(MM_WF + 6 * r + k);
            let m = mm_wb(MM_WF + 6 * r + 3 + k);
            mm_subin(mm_wb(MM_WFT), mm_fb(f, k), s0);
            mm_maxin(m, mm_wb(MM_WFT));
            mm_copy(mm_fb(f, k), s0);
            k = k + 1;
        }
        mm_fri[r] = i + 1;
        if i + 1 >= mm_frn[r] {
            let kk = 0;
            while kk < MM_K fuel MM_K {
                mm_addk(mm_fb(f, kk), mm_wb(MM_WF + 6 * r + 3 + kk), 1);
                kk = kk + 1;
            }
            mm_nfr = r;
        }
    }
    return 0;
}

// A mapping "let x = MAP(...);" taken into f's forms outside loops and
// frames: remembered, with its forms, for an unmapping.
fn mm_unmap_note(f: u64, t: u64) -> u64 {
    let n = mm_nux;
    if n >= 4 || t < 3 || t >= MAX_TOK {
        return 0;
    }
    if !(sf_tv(t) == S_MMAP || sf_tv(t) == S_SYSCALL6) || !sf_isp(t - 1, P_EQ) || sf_tk(t - 2) != TK_IDENT || !sf_iskw(t - 3, S_LET) {
        return 0;
    }
    if sf_tv(t) == S_SYSCALL6 && mm_argc(f, t + 1, 0, 0) != 9 {
        return 0;
    }
    mm_ux[n] = sf_tv(t - 2);
    mm_uxt[n] = t;
    let k = 0;
    while k < MM_K fuel MM_K {
        mm_copy(mm_wb(MM_WUS + 3 * n + k), mm_wb(MM_WS + k));
        k = k + 1;
    }
    mm_nux = n + 1;
    return 1;
}

// "syscall6(11, x, n, ...)" at t in f (mode 0, outside loops and frames):
// x's remembered mapping unmapped whole, in its block: the checkpoint.
fn mm_unmap_at(f: u64, t: u64) -> u64 {
    if f >= SF_FN || mm_ucp != 0 || t < 11 || t >= MAX_TOK - 2 || sf_tv(t) != S_SYSCALL6 || !sf_isp(t + 1, P_LP) {
        return 0;
    }
    if mm_argc(f, t + 1, 0, 0) != 11 {
        return 0;
    }
    let xs = mm_argtok(t + 1, 1);
    if xs == SF_NONE || xs + 1 != mm_ae || sf_tk(xs) != TK_IDENT {
        return 0;
    }
    let x = sf_tv(xs);
    let u = 0;
    let at = 4;
    while u < mm_nux && u < 4 fuel 4 {
        if mm_ux[u] == x {
            at = u;
        }
        u = u + 1;
    }
    if at >= 4 {
        return 0;
    }
    let st = mm_uxt[at];
    if st >= t || mm_letdef(f, x) != st {
        return 0;
    }
    // in the mapping's block: its depth never below the let's on the way
    let d = 0;
    let j = st;
    while j < t fuel MAX_TOK {
        if sf_isp(j, P_LB) {
            d = sf_sadd(d, 1);
        } else if sf_isp(j, P_RB) {
            if d == 0 {
                return 0;
            }
            d = d - 1;
        }
        j = j + 1;
    }
    if d == 1 {
        // the first statement of "if slt(x, 0) == 0 {", that if with no else
        let i = t - 10;
        if !sf_isp(t - 1, P_LB) || !sf_iskw(i, S_IF) || sf_tv(i + 1) != S_SLT || !sf_isp(i + 2, P_LP) || sf_tk(i + 3) != TK_IDENT || sf_tv(i + 3) != x || !sf_isp(i + 4, P_COMMA) || sf_tk(i + 5) != TK_NUM || sf_tv(i + 5) != 0 || !sf_isp(i + 6, P_RP) || !sf_isp(i + 7, P_EQEQ) || sf_tk(i + 8) != TK_NUM || sf_tv(i + 8) != 0 {
            return 0;
        }
        if sf_iskw(sf_match(t - 1) + 1, S_ELSE) {
            return 0;
        }
    } else if d != 0 || !(sf_isp(t - 1, P_SEMI) || sf_isp(t - 1, P_LB) || sf_isp(t - 1, P_RB)) {
        return 0;
    }
    // the length: the mapping's own, its form plus the page
    let ls = mm_argtok(t + 1, 2);
    if ls == SF_NONE {
        return 0;
    }
    mm_arg(f, ls, mm_ae, MM_WE);
    let lf = mm_wb(MM_WE);
    mm_put(lf, 0, sf_sadd(mm_at(lf, 0), 4095));
    let kk = 0;
    let hit = 0;
    while kk < MM_K fuel MM_K {
        let sb = mm_wb(MM_WUS + 3 * at + kk);
        if mm_isinf(sb) {
            return 0;
        }
        let same = 1;
        let z = 1;
        let v = 0;
        while v < MM_V fuel MM_V {
            if mm_at(sb, v) != mm_at(lf, v) {
                same = 0;
            }
            if mm_at(sb, v) != 0 {
                z = 0;
            }
            v = v + 1;
        }
        if same && kk != 0 {
            hit = sf_sadd(hit, 1);
        } else if z == 0 {
            return 0;
        }
        kk = kk + 1;
    }
    if hit != 1 {
        return 0;
    }
    let k = 0;
    while k < MM_K fuel MM_K {
        mm_copy(mm_wb(MM_WUC + k), mm_fb(f, k));
        k = k + 1;
    }
    mm_ucp = at + 1;
    return 1;
}

// At the function's end: its forms the larger of those at the unmapping
// and the rest without the mapping.
fn mm_unmap_fin(f: u64) -> u64 {
    if mm_ucp == 0 || mm_ucp > 4 {
        return 0;
    }
    let at = mm_ucp - 1;
    let k = 0;
    while k < MM_K fuel MM_K {
        let b = mm_fb(f, k);
        mm_subin(mm_wb(MM_WFT), b, mm_wb(MM_WUS + 3 * at + k));
        mm_copy(b, mm_wb(MM_WUC + k));
        mm_maxin(b, mm_wb(MM_WFT));
        k = k + 1;
    }
    mm_ucp = 0;
    return 0;
}

