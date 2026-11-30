// tl0c safety checks (docs/ARCHITECTURE.md, "tl0 safety: past bug classes
// as compile errors"): the attributes a tl0 fn may carry and the checks
// they turn on, run before code generation (tl0c/compile.tl). Their facts
// change the code in two ways: a +, - or * they prove cannot overflow,
// and an index they prove in bounds, is compiled without its trap check
// (sf_pv_final, gen.tl t0_pv; tlc build0 sums), and a @pre some call does
// not prove is checked on entry
// (sf_pv_ck, gen.tl t0_pre_entry), so the facts drawn from it hold.
//
//     @init           an init-phase entry (allocation is allowed in what
//                     only init reaches)
//     @run            a run-phase entry: nothing it reaches may call
//                     arena_alloc, arena_reserve, mmap, or syscall6 with
//                     a number that is not a literal other than mmap,
//                     brk or mremap (error 61)
//     @run(report)    the same reach, counted instead of required: tlc
//                     check0 lists each allocating function it reaches
//                     (runalloc) and build0 does not stop, for a block-path
//                     entry whose reach does not hold @run yet; both kinds
//                     count in the static-allocation meter (sf_lazy_fn)
//     @bound(N)       its worst-case step count, callees included, is at
//                     most N (62), and it is not recursive (63)
//     @total          every trap site in its body is proven unreachable
//                     (65), it calls only @total functions (66) and is not
//                     recursive (67)
//     @consensus      @run and @total
//     @must           its result must be handled: thrown away by an
//                     expression statement (f(x); or f(x) == FULL;), or held
//                     by a local that is never read before it is assigned,
//                     shadowed or goes out of the function, is 64
//
//     @rec(N)         recursion bounded by depth: the first parameter
//                     drops by one at every call around the cycle (69,
//                     also when a member lacks @rec) and enters at most N
//                     (68); cost B (1 + K + ... + K^N) for the members'
//                     own steps B and fan-out K, depth guards proven
//     @pre(p op t && ...)  a precondition on parameters: assumed in the
//                     body, proven at each call (a site; 72 in a @total
//                     caller)
//     @trusted        audited code (typed arena accessors, src-tl/lib/
//                     mem.tl): its sites are counted, not required, and
//                     @total functions may call it
//     @range(N)       before a var: every element (or the scalar) is at
//                     most N; loads are known in [0, N] and every store,
//                     in any function, must be proven to keep it (71);
//                     an arena_alloc result is known below 2^47 (one
//                     hint-less mmap, trapping past its end), so
//                     @range(140737488355328) holds an arena pointer
//     @effect(name) @grant(name)  effect capabilities (90), in effects.tl
//     @after(A)       every call comes after A on every path (132, 134),
//                     in after.tl
//     @ensures(C) @modifies(g, ...)  two-state specs (130, 131, 134), in
//                     ensures.tl: C proven at every return and assumed by
//                     callers after the call; the stores of the function
//                     and its callees kept to the listed globals.
//                     es_check (before the walks) checks the clauses
//                     (134) and @modifies (131); the walk calls es_enter,
//                     es_assigned at each store, es_call_pre and
//                     es_call_post around each call, and es_ret at each
//                     return (130)
//     @roots          a dispatcher (an RPC method switch, a block pipeline
//                     driver): every function it calls directly is a root,
//                     and a root must carry @bound(N) or be @roots itself
//                     (a nested dispatcher), else 78 at the root's line. The
//                     roots come from the call graph, not from annotations on
//                     them, so a handler or stage added to the dispatcher
//                     needs a bound or the build stops. @roots(report) lists
//                     its missing bounds in tlc check0 (78) without stopping
//                     build0, for a dispatcher whose roots are not all
//                     bounded yet; a root's @bound is checked either way.
//                     Bounds are meant to be written in a program's real
//                     limits (@bound(K * MAX_TXS), MAX_TXS the most
//                     transactions a block can hold, every loop on the path
//                     fuelled by such a const), so a nested loop over the
//                     same dimension costs MAX_TXS^2 and is 62.
//
//     @slots(A, ...) before a const or fn: slot regions of a shared
//                     array A (tl0c/own.tl, 96..100)
//
// Without attributes, every function's dropped pure results are 95
// (tl0c/pure.tl).
//
// An attribute that is not one of these, repeated, after priv or not before
// a fn is 60 (one inside a body is pass 2's syntax error 12).
//
// The checks share one walk per function over its tokens (gen.tl compiles
// bodies straight from tokens with no AST, and so does this file), in
// postorder of the call graph so every callee's cost is known first: a
// callee not yet done is on a cycle (it was an open DFS ancestor), which
// makes the caller recursive and its cost unbounded.
//
// Cost (steps): a statement is 1; a call adds 1 + the callee's cost; an if
// is 1 + its condition's calls + the larger branch; a while with fuel F
// and proven iteration bound I (else F) is (min(F, I) + 1) condition
// evaluations and min(F, I) bodies; a function is 1 + its body. Costs
// saturate at SF_INF.
//
// Trap sites (each a jump to tl0c's ud2): + - * overflow, / % by zero,
// << >> sar rotl rotr counts above 63, a[i] out of bounds, a u8 store above
// 255, a while's fuel running out, adc/sbb carries above 1, read, write,
// argv, mprotect, arena_alloc, arena_reserve, mmap, and each function's
// depth guard. Raw sites (not traps, but a crash or halt all the same;
// tl0c/region.tl proves memory ones inside a mapped region):
// load64, load8, store64, store8, call2, syscall6 and exit. The prover
// keeps an interval [lo, hi] per local, from literals, consts, u8 loads,
// & % >> and the conditions of enclosing if/while and && / || operands
// (x < t, x <= t, x > t, x >= t, x == t, x != t, either way round, x and
// !x, joined by &&, t one token), and relations x <= y between locals for
// y - x. A while's fuel trap is proven when a conjunct x < T (or x <= T)
// of its condition has the body's only assignment to x a top-level
// "x = x + K;" (K >= 1), no continue in the body before that step, and hi(T) - lo (that
// + 1) at most the fuel, lo x's lower bound on entry (the body only steps
// x up, so it never drops below it). A depth guard counts as proven when the function is
// not recursive (its callers' depth is the caller's guard's business).
//
// tlc check0 prints all of this per function and a summary (sf_report).

const SF_A_INIT = 1;
const SF_A_RUN = 2;
const SF_A_BOUND = 4;
const SF_A_TOTAL = 8;
const SF_A_MUST = 16;
const SF_A_REC = 32;
const SF_A_PRE = 64;
const SF_A_TRUSTED = 128;
const SF_ARGS = 65536;
const SF_INF = 4611686018427387904;
const SF_ADDR_TOP = 140737488355328;   // 2^47: x86-64 user addresses lie below
const SF_NONE = 18446744073709551615;
const SF_MAXE = 1048576;
const SF_LOG = 1048576;
const SF_REL = 65536;
// sf_fit_add's kinds, past every symbol.
const SF_FIT_SUM = SYM_CAP;
const SF_FIT_MUL = SYM_CAP + SYM_CAP;
// A fit-guard bound a + b <= m (sf_bnd_add): kept as the relation a to
// b + SF_FIT_BND with m in sf_rls and m's version in sf_rlvm.
const SF_FIT_BND = SYM_CAP + SYM_CAP + SYM_CAP;
const SF_IJ = 4096;          // if-join entries over all open ifs and loops
const SF_LW_BUDGET = 65536;  // tokens a function's loop joins may walk quietly
const SF_LW_PASSES = 16;     // quiet body walks for a loop's invariant
const SF_PM = 65536;
const SF_PMSV = 262144;
const SF_VIO = 4096;
const SF_FN = 65536;
// sf_pv_taint's rounds: each but the last sets one of two bits of a
// function or the span global flag.
const SF_PV_ROUNDS = SF_FN + SF_FN + 2;
const SF_GB = 65536;
const SF_DFS_FUEL = 1114112;
const SFK_VAL = 0;
const SFK_NAME = 1;
const SFK_PLACE = 2;

// Attributes per function symbol, the pending ones while pass 1 reads
// them, and each fresh priv symbol's original (+ 1, set by scope.tl) so the
// report can name it.
var sf_attr: [u8; SYM_CAP];
var sf_bnd: [u64; SYM_CAP];
var sf_pa: u64;
var sf_pb: u64;
var sf_orig: [u64; SYM_CAP];
const SF_WBUF = 416;     // sf_words's bytes
var sf_words: [u8; SF_WBUF] = "init run bound total must consensus rec range pre trusted legacy effect grant capacity roots report span once slots after budget insns cost pure_in stage cache ensures modifies event jit modifies_assumed deterministic nondeterministic commutative keyed sorts mode atomic zero_alloc ghost refines unrefined untrusted mem_input mem_budget halts mem_fill mem_once mem_grow cell unspecced span0 cstr export import ";
// @modifies_assumed("reason") per function symbol, and the pending one: the
// function's call2 sites run generated code assumed to store no tl0 global
// (tests/jit_stores checks the generated code; scripts/scorecard.sh counts
// the assumptions), so they neither summarize it as storing every global
// (sf_mods) nor put the tracked globals back to their range (sf_gh_call).
var sf_c2a: [u8; SYM_CAP];
var sf_pc2: u64;
// @roots per function symbol (1, or 2 for @roots(report)), the pending one,
// and per function the strictest dispatcher that calls it (1 strict, 2
// report, 0 none: not a root).
var sf_root: [u8; SYM_CAP];
var sf_proot: u64;
// A pending @refines(REF, ABS) or @unrefined("reason") (1), while pass 1
// reads an item's attributes: only a function may carry one.
var sf_prf: u64;
var sf_rmk: [u8; SF_FN];
var sf_rtxt: [u8; 96] = " @roots\0 @roots(report)\0 root\0roots dispatchers \0 roots \0 bound \0 nested \0 unbound \0 finite \0";
// @rec(N) per function, @pre's "(" token + 1, @range(N) + 1 per var, and
// the pending ones while pass 1 reads them.
var sf_rbnd: [u64; SYM_CAP];
var sf_pret: [u64; SYM_CAP];
var sf_vrng: [u64; SYM_CAP];
var sf_prr: u64;
var sf_ppre: u64;
var sf_pr: u64;
// @slots's "(" + 1 (tl0c/own.tl), while pass 1 reads it.
var sf_psl: u64;
var sf_cmd: [u8; 8] = "check0";
var sf_txt: [u8; 512] = "fn \0 line \0 cost \0inf\0 traps \0 unproven \0 raw \0 alloc\0 run\0 @init\0 @run\0 @bound\0 @total\0 @must\0violation \0summary fns \0 bounded \0 recursive \0 bound_attr \0 total_attr \0 alloc_fns \0 run_reach \0 alloc_in_run \0 violations \0\n\0_\0 recursive\0 unbounded\0 unbounded \0 @rec=\0 @pre\0 @trusted\0site \0 kind \0 inferred \0 dropped \0 slot_args \0 slot_trusted \0";

// The call graph: per function (source order, fl_*) its body's braces and
// its edges; the first direct allocating call's line + 1.
var sf_fi: [u64; SYM_CAP];
var sf_bs: [u64; SF_FN];
var sf_be: [u64; SF_FN];
var sf_ef: [u64; SF_FN];
var sf_en: [u64; SF_FN];
var sf_edge: [u64; SF_MAXE];
// @once: per function symbol; per edge, whether its call sits in its
// caller's guarded region (sf_reach does not follow it); per function, the
// region's tokens [sf_ors, sf_ore), its guard's test (1 for "== 1"), its
// guard var + 1, and per var symbol 1 if it guards some @once function,
// | 2 if some guard tests "== 1"; the fn and token of a local of its name.
var sf_once: [u8; SYM_CAP];
var sf_pon: u64;
var sf_eon: [u8; SF_MAXE];
var sf_ors: [u64; SF_FN];
var sf_ore: [u64; SF_FN];
var sf_ogv: [u64; SF_FN];
var sf_og: [u64; SYM_CAP];
var sf_oset: [u8; SF_FN];
var sf_ogs: [u64; SF_FN];
var sf_shf: [u64; SYM_CAP];
var sf_shp: [u64; SYM_CAP];
// The shadowing local's scope end (its block's closing brace); per @once
// function the token of its guard var's set; sf_reaches' marks and queue.
var sf_she: [u64; SYM_CAP];
var sf_osp: [u64; SF_FN];
var sf_ovis: [u64; SF_FN];
var sf_oq: [u64; SF_FN];
var sf_oep: u64;
@capacity(SF_MAXE, fatal) var sf_ne: u64;
var sf_dal: [u64; SF_FN];
var sf_st: [u8; SF_FN];
var sf_stk: [u64; SF_FN];
var sf_ste: [u64; SF_FN];
var sf_ord: [u64; SF_FN];
@capacity(SF_FN, fatal) var sf_nord: u64;

// Results per function.
var sf_done: [u8; SF_FN];
var sf_rec: [u8; SF_FN];
var sf_cyc: [u8; SF_FN];
var sf_recok: [u8; SF_FN];
// Strongly connected components (Kosaraju over the reversed graph): id + 1
// per function, members per id, members not yet walked per id.
var sf_rf: [u64; SF_FN];
var sf_rn: [u64; SF_FN];
var sf_redge: [u64; SF_MAXE];
var sf_scc: [u64; SF_FN];
var sf_sccn: [u64; SF_FN];
var sf_sccl: [u64; SF_FN];
@capacity(SF_FN, fatal) var sf_nscc: u64;
var sf_rr: [u8; SF_FN];
// @run(report) per function symbol and the pending one (sf_rr is 1 for
// what @run reaches, 2 for what only @run(report) reaches).
var sf_runrep: [u8; SYM_CAP];
var sf_prun: u64;
// The static-allocation meter (docs/ARCHITECTURE.md, "Static allocation on
// the block path"): per function, whether its body has an allocation site
// of any kind (sf_mal0: guarded regions and the mappings sf_alloc_at lets
// through included) and whether it may allocate, itself or through any
// call (sf_mal); what the run-phase reach still allocates: lazy sites
// (sf_lazy_fn) and functions with any (sf_nlzf), the report reach's direct
// allocations (sf_nrar) and its size (sf_nrr2). sf_amap: the last
// sf_alloc_at call let a mapping through.
var sf_mal0: [u8; SF_FN];
var sf_mal: [u8; SF_FN];
var sf_amap: u64;
var sf_nlz: u64;
var sf_nlzf: u64;
var sf_nrar: u64;
var sf_nrr2: u64;
// Warm sites: an @once region or first-use block (kinds once and first)
// in a function every run-phase root that reaches it starts after an @init
// function that reaches it too (the root's @after(I), tl0c/after.tl, I
// @init: I ran first, so the region did, and a guard var is never reset,
// 73/74). Per function: bit k, reached by the k-th such I over every edge
// (sf_wrm); some root that reaches it has no such I or its I does not
// reach it (sf_wbad); the walks' marks (sf_wvis, stamp sf_wst).
var sf_wt: [u64; 8];
@range(8) var sf_nwt: u64;
var sf_wrm: [u8; SF_FN];
var sf_wbad: [u8; SF_FN];
var sf_wvis: [u64; SF_FN];
var sf_wst: u64;
var sf_nwarm: u64;
// Warm by main's startup prefix: for a run-phase entry R, main's top-level
// statements before the first that may reach R (sf_rrv == sf_rst: may reach
// it over every edge, call2 included) run before R first runs, in R's own
// process or in the one it forks from, so what they surely call (sf_wpre ==
// sf_wst2: called on every path that goes on, by a call statement at the top
// level of main or of a function they surely call, before any statement
// that may leave it) has run its @once region or first-use block. sf_pbad:
// some entry that reaches the function has not surely called it first.
// sf_gres: a guard var a run-phase function assigns outside its guarded
// block (74 under @run; under @run(report) a first-use block on it is never
// warm).
var sf_rrv: [u64; SF_FN];
var sf_rst: u64;
var sf_wpre: [u64; SF_FN];
var sf_wst2: u64;
var sf_pbad: [u8; SF_FN];
// Per entry, the line of the statement that ends its prefix (+ 1; 0: none
// or no main), and the last one sf_must_scan found (sf_wpl).
var sf_rpe: [u64; SF_FN];
var sf_wpl: u64;
var sf_gres: [u8; SYM_CAP];
var sf_ztxt: [u8; 184] = "runalloc \0lazy \0 kind \0once\0grow\0map\0static run_report \0 alloc_in_run_report \0 run_lazy \0 run_alloc_fns \0 @run(report)\0first\0warm \0 warm \0 prefix_end \0prefix \0";
var sf_cost: [u64; SF_FN];
var sf_ntr: [u64; SF_FN];
var sf_nun: [u64; SF_FN];
var sf_nraw: [u64; SF_FN];

// The function being walked.
var sf_cur: u64;
var sf_ctot: u64;
var sf_crec: u64;
var sf_ecost: u64;
var sf_lastx: u64;
// Per function (fl_*): it never returns (no return is reachable, and its
// body ends in a statement that leaves: an exit or a call to such a
// function), and the interval of the values it returns. sf_crlo / sf_crhi: the current
// function's so far; sf_ifx: the last if left on every branch.
var sf_noret: [u8; SF_FN];
// The current function's walk: a return that returns was reached (sf_cretr),
// and the walk is past a statement that leaves in an enclosing block
// (sf_dead: what follows is unreachable).
var sf_cretr: u64;
var sf_dead: u64;
// @halts("reason") (docs/ARCHITECTURE.md, "Halts are counted sites"):
// pending while attributes are read; per function symbol, set by
// @halts before it; per file, set by the module form @halts("reason");.
var sf_phalt: u64;
var sf_fnh: [u8; SYM_CAP];
var sf_fileh: [u8; MAX_FILES1];
// Parameter ranges from the calls (sf_param_ranges): per priv function
// (all its callers are in its file, so the ranges are the same in every
// build) and parameter (the first SF_PK), the join of the arguments every
// call passes, collected (sf_pcol) by walks that assume the previous
// round's ranges; a function no call reaches keeps the full range.
const SF_PK = 8;
const SF_PKN = 524288;
var sf_plo: [u64; SF_PKN];
var sf_phi: [u64; SF_PKN];
var sf_jlo: [u64; SF_PKN];
var sf_jhi: [u64; SF_PKN];
var sf_pok: [u8; SF_FN];
var sf_jn: [u8; SF_FN];
var sf_pcol: u64;
// Loop invariants (sf_while): a stack of the locals a loop body assigns,
// with their intervals on entry.
const SF_WX = 4096;
var sf_wxs: [u64; SF_WX];
var sf_wxlo: [u64; SF_WX];
var sf_wxhi: [u64; SF_WX];
@capacity(SF_WX, drop) var sf_nwx: u64;
var sf_rtok: [u8; SF_FN];
// Globals in a function: a scalar global read in a condition or stored is
// tracked as a local (sf_loc 3) until a call, which may store it, puts it
// back to its range (sf_gh). sf_ncall counts calls walked.
const SF_GL = 4096;
var sf_gls: [u64; SF_GL];
@capacity(SF_GL, drop) var sf_ngl: u64;
var sf_ncall: u64;
// Mod summaries' bitsets (sf_mods): every stored scalar global gets an
// index (sf_gix), each function sf_gw words of bits, sf_gw = the indices /
// 64 rounded up, as many as fit SF_MBW words over n_fl functions; a global
// past the bits (sf_ncap) stores everything (sf_mall) where it is stored.
const SF_NG = SYM_CAP;   // stored scalar globals with an index
const SF_MBW = 8388608;  // sf_mb's words, n_fl * sf_gw of them used
const SF_MPASS = 64;
var sf_gix: [u64; SYM_CAP];
@capacity(SF_NG, drop) var sf_ngi: u64;
var sf_mb: [u64; SF_MBW];
var sf_gw: u64;          // words of bits per function
var sf_ncap: u64;        // globals with a bit: sf_gix 1 .. sf_ncap
var sf_mall: [u8; SF_FN];
var sf_mok: u64;
// Inferred ranges (sf_vinf): a global scalar indexing arrays of length up
// to L gets the candidate range L + 1, an array whose elements index
// arrays of length up to L the element range L + 1; walks with
// sf_infer set drop each candidate a store (or a read) can break, until
// none breaks, so the rest hold inductively. sf_psym: the array of the
// last indexed place.
var sf_vinf: [u8; SYM_CAP];
var sf_bnd2: [u64; SYM_CAP];
var sf_vbad: [u8; SYM_CAP];
var sf_nbad: u64;
var sf_ninf: u64;
var sf_ndrop: u64;
var sf_infer: u64;
var sf_psym: u64;
var sf_rtlo: [u64; SF_FN];
var sf_rthi: [u64; SF_FN];
var sf_crlo: u64;
var sf_crhi: u64;
var sf_cret8: u64;
var sf_ifx: u64;
var sf_iftx: u64;                // sf_if: its then block left on every path
// The last statement never goes on (sf_dvx), the last if on no branch
// (sf_ifdv).
var sf_dvx: u64;
// Loop-invariant walks in progress: each walk repeats the body's own loop
// scans, so only a loop outside any other invariant walk whose body is
// shorter than SF_INVT tokens gets one; the rest keep the havoc of their
// assigned locals (deep nests stay linear).
const SF_INVD = 1;
const SF_INVT = 512;
@capacity(SF_INVD, drop) var sf_invd: u64;
var sf_ifdv: u64;
// Re-walks of a @rec cycle's members: sf_quiet drops sites and violations,
// sf_inscc (an SCC id + 1) costs calls inside it as 1, and sf_kmode counts
// only those calls (the fan-out), so sf_unit, a statement's own step, is 0.
var sf_quiet: u64;
// Tokens the current function's loop joins may still walk quietly.
var sf_lwb: u64;
// The loop join a continue in the quietly walked body feeds (sf_lw_fix):
// entries sf_lcb..+sf_lck of the join stack, the condition's tokens
// sf_lccs..sf_lcce, and whether a continue moved a bound (sf_lcmv).
// sf_lck is 0 outside that walk and inside an inner loop's body.
var sf_lcb: u64;
var sf_lck: u64;
var sf_lccs: u64;
var sf_lcce: u64;
var sf_lcbe: u64;
var sf_lcmv: u64;
// The join a break of the loop body being walked feeds (sf_while): entries
// sf_bkb..+sf_bkk; sf_bkk is 0 outside that walk and in an inner loop.
var sf_bkb: u64;
var sf_bkk: u64;
// The pending @must results, kept across a loop join's quiet walks.
var sf_lwpm: [u64; SF_PM];
// The + being checked stays inside a region (tl0c/region.tl).
var sf_rgok: u64;
// Proven sums for code generation: the + being checked's token (sf_opt),
// whether its region proof is a requirement on a parameter (sf_rgdf), and
// per + token over the real walks (sf_pvs): 0 not walked, 1 proven on
// every walk, 2 unproven on some walk, 3 proven but on some walk only by
// a parameter's requirement; sf_pv_final turns those code generation may
// rely on into 4 (gen.tl t0_pv leaves out their jb trap).
var sf_opt: u64;
var sf_rgdf: u64;
var sf_pvs: [u8; MAX_TOK];
var sf_npvd: u64;
// What backs the facts a walk assumed (sf_pv_taint). Per function: a real
// walk's call did not prove its @pre (sf_pvub: gen.tl then checks the
// @pre on entry, sf_pv_ck) or one of its region contracts (sf_pvur: a
// requirement on a parameter, a @span argument; an unchecked caller,
// @trusted, compiles either way); a real walk used a span global's span
// (sf_pvgs); its region facts may rest on a region contract nothing
// backs (sf_pvtr). Per + token: some real walk proved it only by a region
// fact (sf_pvrg).
var sf_pvub: [u8; SF_FN];
var sf_pvur: [u8; SF_FN];
// Per function: a real walk's call did not prove one of its @span
// arguments (sf_pv_sck: gen.tl then checks the span lengths on entry).
var sf_pvus: [u8; SF_FN];
// Per call (the token after its "("): 1 a real walk of a checked caller
// reached it, 2 one did not prove a @span argument there (sf_pvat: the
// call being walked). A copy gen.tl inlines at a call every real walk
// proved (1) skips the callee's span check (sf_pv_cs).
var sf_pvcs: [u8; MAX_TOK];
var sf_pvat: u64;
var sf_pvgs: [u8; SF_FN];
var sf_pvtr: [u8; SF_FN];
// Per call (the token after its "("): a real walk proved the callee's @pre
// there only through a relation (sf_pvpr), or proved a @span(p, n * K) of
// the callee whose length n's interval does not bound n * K below 2^47
// (sf_pvsl). A relation or such a length may rest on region facts, so
// under a caller in sf_pvtr those calls count as unproven (sf_pv_taint).
var sf_pvpr: [u8; MAX_TOK];
var sf_pvsl: [u8; MAX_TOK];
// Per function (sf_pv_taint): its region facts may rest on a contract
// nothing backs on every call, whatever its callers prove (sf_pvta, a
// subset of sf_pvtr); a real walk's call of a function that gives results
// a region did not prove one of that callee's region contracts (sf_pvua);
// it assigns a span global a call's result (sf_pvga); a span global is
// assigned its result (sf_pvgf).
var sf_pvta: [u8; SF_FN];
var sf_pvua: [u8; SF_FN];
var sf_pvga: [u8; SF_FN];
var sf_pvgf: [u8; SF_FN];
// Rule 5 per span global (sf_pv_taint): the uses of a span global's span,
// (function, global), and the assignments that may store a region resting
// on some function's facts, (function, global, kind, j): kind 1 "g =
// F(...)" (j F's index), kind 2 a declared span global's store proven by
// the storing function's own facts (rg_gstore), kind 3 "g = h;" (j h's
// symbol). A global is unsound once one of its assignments may be
// (sf_gun), and only the functions that used that global's span are
// marked. Past either list's capacity the rule falls back to one flag for
// every span global (sf_pgov), as before.
const SF_PGN = 131072;
const SF_PAN = 32768;
var sf_pgu_f: [u64; SF_PGN];
var sf_pgu_g: [u64; SF_PGN];
var sf_npgu: u64;
var sf_pa_f: [u64; SF_PAN];
var sf_pa_g: [u64; SF_PAN];
var sf_pa_k: [u64; SF_PAN];
var sf_pa_j: [u64; SF_PAN];
var sf_npa: u64;
var sf_pgov: u64;
var sf_gun: [u8; SYM_CAP];
var sf_pvrg: [u8; MAX_TOK];
var sf_npvr: u64;
var sf_npvc: u64;
var sf_inscc: u64;
var sf_kmode: u64;
var sf_unit: u64;
// The walked function's first parameter (a @rec depth), and the @range of
// the place an expression last named (+ 1, 0 none).
var sf_p0: u64;
var sf_prng: u64;
// Call arguments: interval and bare local symbol, a stack because
// arguments contain calls.
var sf_asl: [u64; SF_ARGS];
var sf_ash: [u64; SF_ARGS];
var sf_ass: [u64; SF_ARGS];
@capacity(SF_ARGS, fatal) var sf_asp: u64;

// Facts per symbol: whether it is a local, its interval, a version bumped
// on every assignment (relations name the versions they hold for), and a
// pending @must let (its line + 1). Changes to loc/lo/hi go to an undo log
// so if/while/&&/|| can drop the facts their conditions added.
var sf_loc: [u8; SYM_CAP];
var sf_vlo: [u64; SYM_CAP];
var sf_vhi: [u64; SYM_CAP];
// sf_while: each condition token's local's lower bound on loop entry, a
// stack (sf_wlon its top): the body pass walks nested loops before the
// outer loop's sf_iters reads its own entries.
const SF_WLO = 64;
const SF_WLS = 512;
var sf_wlo: [u64; SF_WLS];
var sf_wlon: u64;
var sf_ver: [u64; SYM_CAP];
var sf_pm: [u64; SYM_CAP];
var sf_lgs: [u64; SF_LOG];
// The if join (sf_if): per open if, the locals its branches assign, each
// with the join of its interval over the branches that reach the end.
var sf_ijx: [u64; SF_IJ];
var sf_ijlo: [u64; SF_IJ];
var sf_ijhi: [u64; SF_IJ];
var sf_ijany: [u64; SF_IJ];
// A loop join entry's fuel cap (sf_lw_fix): the most x can reach at the
// loop's head when the body steps it up by K once per pass, else SF_NONE.
var sf_ijcap: [u64; SF_IJ];
@capacity(SF_IJ, drop) var sf_ijn: u64;
var sf_lgl: [u8; SF_LOG];
// Each entry's symbol's version when it was set (sf_rebase).
var sf_lgv: [u64; SF_LOG];
var sf_lglo: [u64; SF_LOG];
var sf_lghi: [u64; SF_LOG];
@capacity(SF_LOG, fatal) var sf_nlg: u64;
var sf_rla: [u64; SF_REL];
var sf_rlb: [u64; SF_REL];
var sf_rlva: [u64; SF_REL];
var sf_rlvb: [u64; SF_REL];
var sf_rls: [u64; SF_REL];
// m's version for a fit-guard bound entry (SF_FIT_BND).
var sf_rlvm: [u64; SF_REL];
@capacity(SF_REL, drop) var sf_nrl: u64;
// The relation an accessor guard's call left (sf_gd_call): 1, else 0.
var sf_rlg: [u8; SF_REL];
var sf_pms: [u64; SF_PM];
@capacity(SF_PM, drop) var sf_npm: u64;
// Pending results saved by each enclosing if: at its start (for the else
// path) and after its then block (to join with the else path).
var sf_pmsv: [u64; SF_PMSV];
@capacity(SF_PMSV, fatal) var sf_npv: u64;

// An expression's lazy result (as gen.tl's): SFK_VAL with [sf_rlo, sf_rhi],
// SFK_NAME sf_rsym, SFK_PLACE of type sf_rty.
var sf_rlo: u64;
var sf_rhi: u64;
var sf_rsym: u64;
var sf_rty: u64;

// Report mode (tlc check0): violations are listed instead of fatal.
var sf_rep: u64;
var sf_vc: [u64; SF_VIO];
var sf_vl: [u64; SF_VIO];
// trusted: counts every violation; only the first SF_VIO are kept.
@capacity(SF_VIO, trusted) var sf_nv: u64;
const SF_US = 65536;
var sf_usk: [u8; SF_US];
var sf_usl: [u64; SF_US];
@capacity(SF_US, drop) var sf_nus: u64;

// ---- pass 1: attributes ----

@total fn sf_weq(st: u64, ws: u64, n: u64) -> u64 {
    let k = 0;
    if n > 64 {
        fail_at(1, 0);
    }
    while k < n fuel 64 {
        if k >= 64 || st >= POOL_CAP || ws >= SF_WBUF {
            fail_at(1, 0);
        }
        let p = st + k;
        let q = ws + k;
        if p >= POOL_CAP || q >= SF_WBUF {
            fail_at(1, 0);
        }
        if sym_pool[p] != sf_words[q] {
            return 0;
        }
        k = k + 1;
    }
    return 1;
}

// The attribute word symbol s spells: 1 init .. 6 consensus .. 10 trusted,
// 11 legacy .. 30 jit, 31 modifies_assumed, 32 deterministic .. 36 sorts,
// 37 mode .. 40 ghost, 41 refines, 42 unrefined, 43 untrusted .. 51
// unspecced, 52 span0, 53 cstr, or 0.
@total fn sf_word_of(s: u64) -> u64 {
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    let n = sym_len[s];
    let st = sym_start[s];
    let i = 0;
    let w = 1;
    let ws = 0;
    while i < SF_WBUF fuel SF_WBUF {
        let c = sf_words[i];
        if c == 0 {
            return 0;
        }
        if c == ' ' {
            if i >= ws && i - ws == n && sf_weq(st, ws, n) {
                return w;
            }
            if w >= 128 {
                fail_at(1, 0);
            }
            w = w + 1;
            ws = i + 1;
        }
        i = i + 1;
    }
    return 0;
}

// Attributes before an item (pass 1, at the item's first token): read into
// sf_pa / sf_pb for decl_fn; they must be followed by [priv] fn, or by ";"
// as a module attribute (tl0c/checked.tl), which returns 1.
fn sf_attrs() -> u64 {
    sf_plg = 0;
    sf_ptr = 0;
    sf_pa = 0;
    sf_pon = 0;
    sf_pb = 0;
    sf_pr = 0;
    sf_prr = 0;
    sf_ppre = 0;
    ef_pc = 0;
    ef_pg = 0;
    af_pp = 0;
    es_pe = 0;
    es_pm = 0;
    bg_p0 = bg_n;
    ic_attr_reset();
    sf_psl = 0;
    sf_proot = 0;
    sf_prun = 0;
    sf_pc2 = 0;
    sf_prf = 0;
    rg_psp0 = 0;
    cy_pn = 0;
    gn_reset_p();
    dt_reset_p();
    sp_reset_p();
    wx_reset_p();
    tn_p = 0;
    let any = 0;
    let seen = 0;
    let tq = tp;
    let ps = priv_sym;
    if tq >= MAX_TOK {
        fail_at(1, 0);
    }
    if ps != 0 && sf_tk(tp) == TK_IDENT && sf_tv(tp) == ps - 1 && sf_isp(tq + 1, P_AT) {
        t0_fail(60);
    }
    let it = 0;
    while it < MAX_TOK && tk_is_p(P_AT) fuel MAX_TOK {
        it = it + 1;
        let tq = tp;
        if tq >= MAX_TOK {
            fail_at(1, 0);
        }
        tp = tq + 1;
        any = 1;
        if sf_tk(tp) != TK_IDENT {
            t0_fail(60);
        }
        let w = sf_word_of(sf_tv(tp));
        if w >= 64 {
            fail_at(1, 0);
        }
        // @budget may repeat (one per stage), @ensures too (one per clause)
        if w == 0 || (((seen >> w) & 1) == 1 && w != 21 && w != 27) {
            t0_fail(60);
        }
        seen = seen | (1 << w);
        let tq = tp;
        if tq >= MAX_TOK {
            fail_at(1, 0);
        }
        tp = tq + 1;
        if w == 1 {
            sf_pa = sf_pa | SF_A_INIT;
        } else if w == 2 {
            sf_pa = sf_pa | SF_A_RUN;
            if eat_p(P_LP) {
                if sf_tk(tp) != TK_IDENT || sf_word_of(sf_tv(tp)) != 16 {
                    t0_fail(60);
                }
                let tq = tp;
                if tq >= MAX_TOK {
                    fail_at(1, 0);
                }
                tp = tq + 1;
                want_p(P_RP);
                sf_prun = 1;
            }
        } else if w == 3 {
            sf_pa = sf_pa | SF_A_BOUND;
            if eat_p(P_LP) == 0 {
                t0_fail(60);
            }
            sf_pb = ce_value(ce_expr(1));
            want_p(P_RP);
        } else if w == 4 {
            sf_pa = sf_pa | SF_A_TOTAL;
        } else if w == 5 {
            sf_pa = sf_pa | SF_A_MUST;
        } else if w == 6 {
            sf_pa = sf_pa | SF_A_RUN | SF_A_TOTAL;
        } else if w == 7 || w == 8 {
            if eat_p(P_LP) == 0 {
                t0_fail(60);
            }
            let v = ce_value(ce_expr(1));
            want_p(P_RP);
            if w == 7 {
                sf_pa = sf_pa | SF_A_REC;
                sf_prr = v;
            } else {
                if v == T0_U64_MAX {
                    t0_fail(60);
                }
                sf_pr = v + 1;
            }
        } else if w == 14 {
            cy_attr();
        } else if w == 15 {
            sf_proot = 1;
            if eat_p(P_LP) {
                if sf_tk(tp) != TK_IDENT || sf_word_of(sf_tv(tp)) != 16 {
                    t0_fail(60);
                }
                let tq = tp;
                if tq >= MAX_TOK {
                    fail_at(1, 0);
                }
                tp = tq + 1;
                want_p(P_RP);
                sf_proot = 2;
            }
        } else if w == 16 {
            tp = tp - 1;
            t0_fail(60);
        } else if w == 9 {
            if tk_is_p(P_LP) == 0 {
                t0_fail(60);
            }
            sf_pa = sf_pa | SF_A_PRE;
            let tq = tp;
            if tq >= MAX_TOK {
                fail_at(1, 0);
            }
            sf_ppre = tq + 1;
            tp = sf_match(tp) + 1;
        } else if w == 10 {
            // @trusted("reason"): the reason is required.
            if eat_p(P_LP) == 0 {
                t0_fail(60);
            }
            if sf_tk(tp) != TK_STR {
                t0_fail(60);
            }
            let tq = tp;
            if tq >= MAX_TOK {
                fail_at(1, 0);
            }
            sf_ptr = tq + 1;
            tp = tq + 1;
            want_p(P_RP);
            sf_pa = sf_pa | SF_A_TRUSTED;
        } else if w == 11 {
            sf_plg = 1;
        } else if w == 17 {
            // @span(p, n, ...): tl0c/region.tl.
            if tk_is_p(P_LP) == 0 {
                t0_fail(60);
            }
            let tq = tp;
            if tq >= MAX_TOK {
                fail_at(1, 0);
            }
            rg_pspan = tq + 1;
            tp = sf_match(tp) + 1;
        } else if w == 52 {
            // @span0(p, K, ...): tl0c/region.tl rg_spans0.
            if tk_is_p(P_LP) == 0 {
                t0_fail(60);
            }
            let tq = tp;
            if tq >= MAX_TOK {
                fail_at(1, 0);
            }
            rg_psp0 = tq + 1;
            tp = sf_match(tp) + 1;
        } else if w == 18 {
            sf_pon = 1;
        } else if w == 19 {
            // @slots(...): tl0c/own.tl.
            if tk_is_p(P_LP) == 0 {
                t0_fail(60);
            }
            let tq = tp;
            if tq >= MAX_TOK {
                fail_at(1, 0);
            }
            sf_psl = tq + 1;
            tp = sf_match(tp) + 1;
        } else if w == 12 || w == 13 {
            ef_attr(w - 12);
        } else if w == 20 {
            af_attr();
        } else if w == 21 {
            bg_attr();
        } else if w == 22 {
            ic_attr_insns();
        } else if w == 23 {
            ic_attr_cost();
        } else if w >= 24 && w <= 26 {
            // @pure_in(G, ...), @stage(...), @cache(G): tl0c/gens.tl
            gn_attr(w - 24);
        } else if w == 27 {
            // @ensures(C), @modifies(g, ...): tl0c/ensures.tl.
            es_attr(0);
        } else if w == 28 {
            es_attr(1);
        } else if w == IC_WORD_EVENT {
            ic_attr_event();
        } else if w == IC_WORD_JIT {
            ic_attr_jit();
        } else if w == 31 {
            // @modifies_assumed("reason"): the reason is required.
            if eat_p(P_LP) == 0 {
                t0_fail(60);
            }
            if sf_tk(tp) != TK_STR {
                t0_fail(60);
            }
            let tq = tp;
            if tq >= MAX_TOK {
                fail_at(1, 0);
            }
            tp = tq + 1;
            want_p(P_RP);
            sf_pc2 = 1;
        } else if w >= 32 && w <= 36 {
            // @deterministic, @nondeterministic("r"), @commutative,
            // @keyed(K), @sorts: tl0c/det.tl
            dt_attr(w);
        } else if w >= 37 && w <= 40 {
            // @mode(...), @atomic, @zero_alloc, @ghost(...): tl0c/modes.tl
            md_attr(w - 37);
        } else if w == 41 || w == 42 {
            // @refines(REF, ABS): the function is an engine step that
            // refines the reference step REF under the abstraction ABS
            // (abs(step(s)) == REF(abs(s))); @unrefined("reason"): an
            // engine step with no refinement proof, and why. Neither
            // changes the code: the refinement checkers
            // (src-tl/tests/refck_*.tl) discharge each @refines, and
            // scripts/meter.sh (docs/ARCHITECTURE.md, "Refinement")
            // counts them and requires one of the two on every engine step
            // function in its scope.
            if eat_p(P_LP) == 0 {
                t0_fail(60);
            }
            if w == 41 {
                if sf_tk(tp) != TK_IDENT {
                    t0_fail(60);
                }
                let tq = tp;
                if tq >= MAX_TOK {
                    fail_at(1, 0);
                }
                tp = tq + 1;
                if eat_p(P_COMMA) {
                    if sf_tk(tp) != TK_IDENT {
                        t0_fail(60);
                    }
                    let tq = tp;
                    if tq >= MAX_TOK {
                        fail_at(1, 0);
                    }
                    tp = tq + 1;
                }
            } else {
                if sf_tk(tp) != TK_STR {
                    t0_fail(60);
                }
                let tq = tp;
                if tq >= MAX_TOK {
                    fail_at(1, 0);
                }
                tp = tq + 1;
            }
            want_p(P_RP);
            // one of the two, not both
            if ((seen >> 41) & 3) == 3 {
                t0_fail(60);
            }
            sf_prf = 1;
        } else if w == 43 {
            // @untrusted: tl0c/taint.tl.
            tn_attr();
        } else if w == 44 {
            // @mem_input("NAME"), @mem_budget(N): tl0c/mem.tl
            mm_attr(0);
        } else if w == 45 {
            mm_attr(1);
        } else if w == 46 {
            // @halts("reason"): the reason is required.
            if eat_p(P_LP) == 0 {
                t0_fail(60);
            }
            if sf_tk(tp) != TK_STR {
                t0_fail(60);
            }
            let tq = tp;
            if tq >= MAX_TOK {
                fail_at(1, 0);
            }
            tp = tq + 1;
            want_p(P_RP);
            sf_phalt = 1;
        } else if w == 47 {
            // @mem_fill(C, K, W, "reason"): tl0c/mem.tl
            mm_attr(2);
        } else if w == 48 {
            // @mem_once("reason"), @mem_grow("reason"): tl0c/mem.tl
            mm_attr(5);
        } else if w == 49 {
            mm_attr(4);
        } else if w == 50 {
            // @cell(K[, G]), @unspecced("why"): tl0c/specs.tl
            sp_attr(0);
        } else if w == 51 {
            sp_attr(1);
        } else if w == 54 || w == 55 {
            // @export("name"), @import("module", "name"): tl0c/wasm.tl
            wx_attr(w);
        } else if w == 53 {
            // @cstr(p, K): tl0c/region.tl.
            if tk_is_p(P_LP) == 0 {
                t0_fail(60);
            }
            let tq = tp;
            if tq >= MAX_TOK {
                fail_at(1, 0);
            }
            rg_pcstr = tq + 1;
            tp = sf_match(tp) + 1;
        }
    }
    if any && tk_is_p(P_SEMI) {
        if es_pe != 0 || es_pm != 0 || sf_prf != 0 || tn_p != 0 || sp_pending() {
            t0_fail(60);
        }
        bg_not_fn();
        if ic_pending() {
            t0_fail(60);
        }
        return sf_module_attr();
    }
    if sf_plg {
        t0_fail(60);
    }
    dt_item_attr();
    if any {
        let j = tp;
        if scope_priv_at(j) {
            if j >= MAX_TOK {
                fail_at(1, 0);
            }
            j = j + 1;
        }
        // @range alone before a var; the others before a fn.
        let want = S_FN;
        if sf_pr != 0 || cy_pn != 0 || gn_pcache != 0 || mm_pending_var() {
            if sf_pr != 0 && cy_pn != 0 {
                t0_fail(60);
            }
            want = S_VAR;
            if sf_pa != 0 || sf_pon != 0 || ef_pc != 0 || ef_pg != 0 || af_pp != 0 || bg_n != bg_p0 || sf_proot != 0 || ic_pending() || gn_ppure != 0 || es_pe != 0 || es_pm != 0 || sf_pc2 != 0 || sf_prf != 0 || mm_pending_fn() || sf_phalt != 0 || sp_pu != 0 {
                tp = j;
                t0_fail(60);
            }
        }
        // @keyed(K) alone may come before a var (tl0c/det.tl).
        if want == S_FN && dt_var_only() && sf_pa == 0 && sf_prf == 0 && sf_pon == 0 && ef_pc == 0 && ef_pg == 0 && af_pp == 0 && sf_proot == 0 && rg_pspan == 0 && sf_psl == 0 && bg_n == bg_p0 && ic_pending() == 0 && es_pe == 0 && es_pm == 0 && sf_iskw(j, S_VAR) {
            want = S_VAR;
        }
        // @cell(K) alone may come before a var (tl0c/specs.tl).
        if want == S_FN && sp_var_only() && sf_pa == 0 && sf_prf == 0 && sf_pon == 0 && ef_pc == 0 && ef_pg == 0 && af_pp == 0 && sf_proot == 0 && rg_pspan == 0 && sf_psl == 0 && bg_n == bg_p0 && ic_pending() == 0 && es_pe == 0 && es_pm == 0 && sf_iskw(j, S_VAR) {
            want = S_VAR;
        }
        // @stage alone may come before a var or a const (tl0c/gens.tl).
        if want == S_FN && sf_pa == 0 && sf_prf == 0 && sf_pon == 0 && ef_pc == 0 && ef_pg == 0 && af_pp == 0 && sf_proot == 0 && rg_pspan == 0 && sf_psl == 0 && bg_n == bg_p0 && ic_pending() == 0 && (gn_want(j) != 0 || tn_want(j) != 0) {
            want = sf_tv(j);
        }
        // @span(K) alone may come before a var (tl0c/region.tl rg_gspans).
        if want == S_FN && rg_pspan != 0 && sf_pa == 0 && sf_pon == 0 && ef_pc == 0 && ef_pg == 0 && af_pp == 0 && sf_proot == 0 && sf_psl == 0 && bg_n == bg_p0 && ic_pending() == 0 && es_pe == 0 && es_pm == 0 && sf_pc2 == 0 && sf_iskw(j, S_VAR) {
            want = S_VAR;
        }
        // @slots alone may also come before a const (tl0c/own.tl).
        let lone = sf_psl != 0 && sf_pa == 0 && sf_prf == 0 && sf_pon == 0 && rg_pspan == 0 && sf_proot == 0 && cy_pn == 0 && sf_pr == 0 && ef_pc == 0 && ef_pg == 0 && af_pp == 0 && bg_n == bg_p0 && ic_pending() == 0 && es_pe == 0 && es_pm == 0;
        // @span0 only before a fn.
        if rg_psp0 != 0 && want != S_FN {
            tp = j;
            t0_fail(60);
        }
        if !(sf_tk(j) == TK_IDENT && sf_tv(j) == want) && !(lone && sf_iskw(j, S_CONST)) {
            tp = j;
            t0_fail(60);
        }
        if sf_psl != 0 {
            ow_note(j, sf_psl);
        }
    }
    return 0;
}

// The var item name's @range.
@total fn sf_attr_var(name: u64) -> u64 {
    if name >= SYM_CAP {
        fail_at(1, 0);
    }
    sf_vrng[name] = sf_pr;
    sf_pr = 0;
    rg_vsp[name] = rg_pspan;
    rg_pspan = 0;
    rg_pcstr = 0;
    cy_attr_var(name);
    dt_attr_var(name);
    mm_attr_var(name);
    sp_attr_var(name);
    return 0;
}

// decl_fn: function name's attributes.
@total fn sf_attr_fn(name: u64) -> u64 {
    if name >= SYM_CAP {
        fail_at(1, 0);
    }
    let pa = sf_pa;
    if pa > 255 {
        fail_at(1, 0);
    }
    if sf_phalt {
        // @halts is @total that may halt: checked, an attribute (no
        // inferred parameter ranges, tl0c/infer.tl), its halt sites allowed.
        pa = pa | SF_A_TOTAL;
        sf_fnh[name] = 1;
        sf_phalt = 0;
    }
    sf_attr[name] = pa;
    sf_bnd[name] = sf_pb;
    sf_rbnd[name] = sf_prr;
    sf_pret[name] = sf_ppre;
    rg_spn[name] = rg_pspan;
    rg_pspan = 0;
    rg_sp0[name] = rg_psp0;
    rg_psp0 = 0;
    rg_csn[name] = rg_pcstr;
    rg_pcstr = 0;
    sf_trs[name] = sf_ptr;
    sf_once[name] = sf_pon;
    sf_pon = 0;
    sf_ptr = 0;
    ef_attr_fn(name);
    af_attr_fn(name);
    es_attr_fn(name);
    sp_attr_fn(name);
    bg_attr_fn(name);
    ic_attr_fn(name);
    dt_attr_fn(name);
    mm_attr_fn(name);
    sf_root[name] = sf_proot;
    sf_proot = 0;
    if sf_prun != 0 {
        sf_runrep[name] = 1;
    } else {
        sf_runrep[name] = 0;
    }
    sf_prun = 0;
    sf_c2a[name] = sf_pc2;
    sf_pc2 = 0;
    sf_pa = 0;
    sf_pb = 0;
    sf_prr = 0;
    sf_ppre = 0;
    return 0;
}

// ---- arithmetic that saturates instead of trapping ----

@total fn sf_sadd(a: u64, b: u64) -> u64 {
    if a >= SF_INF || b >= SF_INF || a >= SF_INF - b {
        return SF_INF;
    }
    return a + b;
}

@total fn sf_smul(a: u64, b: u64) -> u64 {
    if a == 0 || b == 0 {
        return 0;
    }
    if a >= SF_INF || b >= SF_INF || a > SF_INF / b {
        return SF_INF;
    }
    return a * b;
}

@total fn sf_add64(a: u64, b: u64) -> u64 {
    if a > T0_U64_MAX - b {
        return T0_U64_MAX;
    }
    return a + b;
}

fn sf_mul64(a: u64, b: u64) -> u64 {
    if b == 0 {
        return 0;
    }
    if a > T0_U64_MAX / b {
        return T0_U64_MAX;
    }
    return a * b;
}

@total fn sf_max(a: u64, b: u64) -> u64 {
    if a > b {
        return a;
    }
    return b;
}

@total fn sf_min(a: u64, b: u64) -> u64 {
    if a < b {
        return a;
    }
    return b;
}

// Every bit at or below x's highest bit.
@total fn sf_smear(x: u64) -> u64 {
    let v = x | (x >> 1);
    v = v | (v >> 2);
    v = v | (v >> 4);
    v = v | (v >> 8);
    v = v | (v >> 16);
    v = v | (v >> 32);
    return v;
}

// ---- tokens ----

// Token kind, value and line at t, checked against the token capacity.
@total fn sf_tk(t: u64) -> u64 {
    if t >= MAX_TOK {
        fail_at(1, 0);
    }
    return tok_kind[t];
}

@total fn sf_tv(t: u64) -> u64 {
    if t >= MAX_TOK {
        fail_at(1, 0);
    }
    return tok_val[t];
}

// b + k for an if-join span, checked against SF_IJ.
@total fn sf_ijend(b: u64, k: u64) -> u64 {
    if b > SF_IJ || k > SF_IJ - b {
        fail_at(1, 0);
    }
    let e = b + k;
    if e > SF_IJ {
        fail_at(1, 0);
    }
    return e;
}

// The end of function x's out-edges in sf_edge, checked against SF_MAXE.
@total fn sf_eend(x: u64) -> u64 {
    if x >= SF_FN {
        fail_at(1, 0);
    }
    let b = sf_ef[x];
    let n = sf_en[x];
    if b > SF_MAXE || n > SF_MAXE - b {
        fail_at(1, 0);
    }
    let e = b + n;
    if e > SF_MAXE {
        fail_at(1, 0);
    }
    return e;
}

// x - n and x + n for token positions and counts, checked.
@total fn sf_csub(x: u64, n: u64) -> u64 {
    if x < n {
        fail_at(1, 0);
    }
    return x - n;
}

@total fn sf_cadd(x: u64, n: u64) -> u64 {
    if x > T0_U64_MAX - n {
        fail_at(1, 0);
    }
    return x + n;
}

// The function index symbol s names (sf_fi holds it plus one), checked.
@total fn sf_fn_of(s: u64) -> u64 {
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    let f = sf_fi[s];
    if f == 0 || f > SF_FN {
        fail_at(1, 0);
    }
    return f - 1;
}

// Function i's name symbol and its first token, checked.
@total fn sf_fs(i: u64) -> u64 {
    if i >= MAX_FN {
        fail_at(1, 0);
    }
    let s = fl_sym[i];
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    return s;
}

@total fn sf_ft(i: u64) -> u64 {
    if i >= MAX_FN {
        fail_at(1, 0);
    }
    return fl_tok[i];
}

// The symbol an identifier token at t names, checked against SYM_CAP.
@total fn sf_ts(t: u64) -> u64 {
    if t >= MAX_TOK {
        fail_at(1, 0);
    }
    let s = tok_val[t];
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    return s;
}

@total fn sf_tl(t: u64) -> u64 {
    if t >= MAX_TOK {
        fail_at(1, 0);
    }
    return tok_line[t];
}

@total fn sf_isp(t: u64, p: u64) -> u64 {
    if t >= MAX_TOK {
        fail_at(1, 0);
    }
    return tok_kind[t] == TK_P && tok_val[t] == p;
}

@total fn sf_iskw(t: u64, s: u64) -> u64 {
    if t >= MAX_TOK {
        fail_at(1, 0);
    }
    return tok_kind[t] == TK_IDENT && tok_val[t] == s;
}

// Token tables for the checker's scans, built by sf_tt_build when
// sf_check starts (the lexer, enum and scope passes are done, and nothing
// writes tok_kind or tok_val after them; t0_lex clears sf_tt_ok). A scan
// over a region visits only the tokens its test can hold at, in order, so
// a nest d deep is no longer O(d) per level and O(d^2) in all (100,000
// nested ifs took minutes to reject):
//   sf_mt[t]   what sf_match's scan returns for an opener t;
//   sf_mp[t]   for a ( or [ at t, the ) or ] that brings the count of
//              both kinds back to t's level (sf_assume_d's count);
//   sf_nc[t]   the first u >= t that may be a call ("f(", sf_tt_call);
//   sf_nx[t]   the first u >= t that may be an assignment or a let
//              (sf_tt_asg);
//   sf_nj[t]   the first u >= t that may be an assignment sf_ij_push
//              counts (sf_tt_ij), and sf_nr[u] the next such token after
//              u with another symbol (a run of one local's assignments
//              adds it once);
//   sf_ie[ce]  sf_if_end(ce) + 1 once known (0 before);
//   sf_bd[t]   MAX_TOK + the braces opened minus closed before t;
//   symbol indexes: positions below t0_n_tok grouped by symbol, in token
//   order (SF_IX_ALL every identifier, SF_IX_ASG one before "=" or after
//   "let", SF_IX_LET the name after "let"), class c's symbol s at
//   sf_ix_off(c, s) to sf_ix_off(c, s + 1).
// The next-token tables cover tokens below sf_tt_lim; past it a scan
// visits every token, as before. Each scan still tests its own form at
// each token it visits, so it does exactly what the full scan did.
var sf_mt: [u64; MAX_TOK];
var sf_mp: [u64; MAX_TOK];
var sf_nc: [u64; MAX_TOK];
var sf_nx: [u64; MAX_TOK];
var sf_nj: [u64; MAX_TOK];
var sf_nr: [u64; MAX_TOK];
var sf_ie: [u64; MAX_TOK];
var sf_bd: [u64; MAX_TOK];
var sf_oc_pos: [u64; MAX_TOK];
var sf_oa_pos: [u64; MAX_TOK];
var sf_ol_pos: [u64; MAX_TOK];
var sf_oc_off: [u64; SF_OC];
var sf_oa_off: [u64; SF_OC];
var sf_ol_off: [u64; SF_OC];
var sf_oc_cur: [u64; SF_OC];
var sf_tt_lim: u64;
// Whether an identifier below sf_tt_lim names a symbol past SYM_CAP.
var sf_tt_big: u64;
// The first TK_EOF token (MAX_TOK when none below sf_tt_lim).
var sf_tt_eof: u64;
const SF_OC = SYM_CAP + 1;
const SF_IX_ALL = 0;
const SF_IX_ASG = 1;
const SF_IX_LET = 2;

// Whether token u may be a call: an identifier before "(", or one a
// call scan fails on (the last token).
@total fn sf_tt_call(u: u64) -> u64 {
    if u >= MAX_TOK {
        fail_at(1, 0);
    }
    if tok_kind[u] != TK_IDENT {
        return 0;
    }
    if u + 1 >= MAX_TOK || tok_val[u] >= SYM_CAP {
        return 1;
    }
    return tok_kind[u + 1] == TK_P && tok_val[u + 1] == P_LP;
}

// Whether token u may be an assignment's target ("x ="), a let ("let x")
// or the name a let declares, or one those scans fail on.
@total fn sf_tt_asg(u: u64) -> u64 {
    if u >= MAX_TOK {
        fail_at(1, 0);
    }
    if tok_kind[u] != TK_IDENT {
        return 0;
    }
    if u + 1 >= MAX_TOK || tok_val[u] >= SYM_CAP {
        return 1;
    }
    if tok_kind[u + 1] == TK_P && tok_val[u + 1] == P_EQ {
        return 1;
    }
    if tok_val[u] == S_LET && tok_kind[u + 1] == TK_IDENT {
        return 1;
    }
    return u > 0 && tok_kind[u - 1] == TK_IDENT && tok_val[u - 1] == S_LET;
}

// Whether token u may be an assignment sf_ij_push counts ("x =" not
// after "." or "let"), or one its scan fails on.
@total fn sf_tt_ij(u: u64) -> u64 {
    if u >= MAX_TOK {
        fail_at(1, 0);
    }
    if tok_kind[u] != TK_IDENT || u == 0 {
        return 0;
    }
    if u + 1 >= MAX_TOK || tok_val[u] >= SYM_CAP {
        return 1;
    }
    if tok_kind[u + 1] != TK_P || tok_val[u + 1] != P_EQ {
        return 0;
    }
    if tok_kind[u - 1] == TK_P && tok_val[u - 1] == P_DOT {
        return 0;
    }
    return !(tok_kind[u - 1] == TK_IDENT && tok_val[u - 1] == S_LET);
}

// Which symbol indexes hold token u (below t0_n_tok): bit c for class c.
@total fn sf_tt_cls(u: u64) -> u64 {
    if u >= MAX_TOK - 1 {
        fail_at(1, 0);
    }
    if tok_kind[u] != TK_IDENT || tok_val[u] >= SYM_CAP {
        return 0;
    }
    let m = 1;
    let after_let = u > 0 && tok_kind[u - 1] == TK_IDENT && tok_val[u - 1] == S_LET;
    if after_let || (tok_kind[u + 1] == TK_P && tok_val[u + 1] == P_EQ) {
        m = m | 2;
    }
    if after_let {
        m = m | 4;
    }
    return m;
}

// The first token at or after t that sf_tt_call marks; t itself past the
// table (or before sf_tt_build), so a scan visits every token there.
@total fn sf_nct(t: u64) -> u64 {
    if t >= sf_tt_lim || t >= MAX_TOK || sf_tt_ok == 0 {
        return t;
    }
    return sf_nc[t];
}

// The same for sf_tt_asg.
@total fn sf_nxt(t: u64) -> u64 {
    if t >= sf_tt_lim || t >= MAX_TOK || sf_tt_ok == 0 {
        return t;
    }
    return sf_nx[t];
}

// The same for sf_tt_ij.
@total fn sf_njt(t: u64) -> u64 {
    if t >= sf_tt_lim || t >= MAX_TOK || sf_tt_ok == 0 {
        return t;
    }
    return sf_nj[t];
}

// After sf_ij_push's scan visited u: the next token it need visit (one
// more of u's symbol does nothing: already pushed, or not a live local).
@total fn sf_njr(u: u64) -> u64 {
    if u >= MAX_TOK - 1 {
        return u + 1;
    }
    if u + 1 >= sf_tt_lim || sf_tt_ok == 0 {
        return u + 1;
    }
    return sf_nr[u];
}

// The opener stack of one bracket kind (top + 1, 0 when empty), linked
// through sf_mt: push t.
@total fn sf_tt_push(top: u64, t: u64) -> u64 {
    if t >= MAX_TOK {
        fail_at(1, 0);
    }
    sf_mt[t] = top;
    return t + 1;
}

// The same for sf_mp's stack.
@total fn sf_mp_push(top: u64, t: u64) -> u64 {
    if t >= MAX_TOK {
        fail_at(1, 0);
    }
    sf_mp[t] = top;
    return t + 1;
}

@total fn sf_mp_pop(top: u64, j: u64) -> u64 {
    if top == 0 || top > MAX_TOK {
        fail_at(1, 0);
    }
    let o = top - 1;
    let nt = sf_mp[o];
    sf_mp[o] = j;
    return nt;
}

// sf_mp[t] for a ( or [ at t below t0_n_tok, else MAX_TOK.
@total fn sf_mp_at(t: u64) -> u64 {
    if sf_tt_ok == 0 || t >= t0_n_tok || t >= MAX_TOK || tok_kind[t] != TK_P {
        return MAX_TOK;
    }
    if tok_val[t] != P_LP && tok_val[t] != P_LS {
        return MAX_TOK;
    }
    return sf_mp[t];
}

// Pop the stack top (nonzero), its match j; returns the new top.
@total fn sf_tt_pop(top: u64, j: u64) -> u64 {
    if top == 0 || top > MAX_TOK {
        fail_at(1, 0);
    }
    let o = top - 1;
    let nt = sf_mt[o];
    sf_mt[o] = j;
    return nt;
}

fn sf_tt_build() -> u64 {
    sf_tt_ok = 0;
    let n = t0_n_tok;
    if n >= MAX_TOK {
        fail_at(1, 0);
    }
    // Matches: each kind matches only its own closers, as sf_match's count
    // does; an opener left open matches n (the end of its scan). Brace
    // depths alongside.
    let a = 0;
    let b = 0;
    let c = 0;
    let p = 0;
    let bd = MAX_TOK;
    let t = 0;
    while t < n fuel MAX_TOK {
        sf_bd[t] = bd;
        if tok_kind[t] == TK_P {
            let v = tok_val[t];
            if v == P_LP || v == P_LS {
                p = sf_mp_push(p, t);
            } else if (v == P_RP || v == P_RS) && p != 0 {
                p = sf_mp_pop(p, t);
            }
            if v == P_LP {
                a = sf_tt_push(a, t);
            } else if v == P_LS {
                b = sf_tt_push(b, t);
            } else if v == P_LB {
                c = sf_tt_push(c, t);
                if bd >= 2 * MAX_TOK {
                    fail_at(1, 0);
                }
                bd = bd + 1;
            } else if v == P_RP && a != 0 {
                a = sf_tt_pop(a, t);
            } else if v == P_RS && b != 0 {
                b = sf_tt_pop(b, t);
            } else if v == P_RB {
                if c != 0 {
                    c = sf_tt_pop(c, t);
                }
                if bd == 0 {
                    fail_at(1, 0);
                }
                bd = bd - 1;
            }
        }
        t = t + 1;
    }
    sf_bd[n] = bd;
    let q = 0;
    while a != 0 && q < MAX_TOK fuel MAX_TOK {
        q = q + 1;
        a = sf_tt_pop(a, n);
    }
    q = 0;
    while b != 0 && q < MAX_TOK fuel MAX_TOK {
        q = q + 1;
        b = sf_tt_pop(b, n);
    }
    q = 0;
    while c != 0 && q < MAX_TOK fuel MAX_TOK {
        q = q + 1;
        c = sf_tt_pop(c, n);
    }
    q = 0;
    while p != 0 && q < MAX_TOK fuel MAX_TOK {
        q = q + 1;
        p = sf_mp_pop(p, n);
    }
    // Next call and next assignment, backwards over the tokens a scan can
    // reach (a region ends at most a token or two past n).
    let lim = MAX_TOK;
    if n < MAX_TOK - 8 {
        lim = n + 8;
    }
    let u = lim;
    let nc = lim;
    let nx = lim;
    let nj = lim;
    sf_tt_big = 0;
    sf_tt_eof = MAX_TOK;
    while u > 0 fuel MAX_TOK {
        u = u - 1;
        if tok_kind[u] == TK_EOF {
            sf_tt_eof = u;
        }
        if tok_kind[u] == TK_IDENT && tok_val[u] >= SYM_CAP {
            sf_tt_big = 1;
        }
        if sf_tt_call(u) {
            nc = u;
        }
        if sf_tt_asg(u) {
            nx = u;
        }
        // sf_nr[u]: the next sf_tt_ij token after u, past a run of u's
        // symbol (a token sf_ij_push fails on ends a run).
        let nr = nj;
        if nj < lim && tok_val[nj] == tok_val[u] && tok_val[u] < SYM_CAP && nj + 1 < MAX_TOK {
            nr = sf_nr[nj];
        }
        sf_nr[u] = nr;
        if sf_tt_ij(u) {
            nj = u;
        }
        sf_nc[u] = nc;
        sf_nx[u] = nx;
        sf_nj[u] = nj;
        sf_ie[u] = 0;
    }
    sf_tt_lim = lim;
    sf_ix_build(SF_IX_ALL);
    sf_ix_build(SF_IX_ASG);
    sf_ix_build(SF_IX_LET);
    sf_tt_ok = 1;
    return 0;
}

// Offset s of class c's index.
@total fn sf_ix_off(c: u64, s: u64) -> u64 {
    if s >= SF_OC {
        fail_at(1, 0);
    }
    let o = sf_oc_off[s];
    if c == SF_IX_ASG {
        o = sf_oa_off[s];
    } else if c == SF_IX_LET {
        o = sf_ol_off[s];
    }
    if o > MAX_TOK {
        fail_at(1, 0);
    }
    return o;
}

@total fn sf_ix_setoff(c: u64, s: u64, o: u64) -> u64 {
    if s >= SF_OC {
        fail_at(1, 0);
    }
    if c == SF_IX_ASG {
        sf_oa_off[s] = o;
    } else if c == SF_IX_LET {
        sf_ol_off[s] = o;
    } else {
        sf_oc_off[s] = o;
    }
    return 0;
}

// Position k of class c's index.
@total fn sf_ix_at(c: u64, k: u64) -> u64 {
    if k >= MAX_TOK {
        fail_at(1, 0);
    }
    if c == SF_IX_ASG {
        return sf_oa_pos[k];
    } else if c == SF_IX_LET {
        return sf_ol_pos[k];
    }
    return sf_oc_pos[k];
}

@total fn sf_ix_set(c: u64, k: u64, t: u64) -> u64 {
    if k >= MAX_TOK {
        fail_at(1, 0);
    }
    if c == SF_IX_ASG {
        sf_oa_pos[k] = t;
    } else if c == SF_IX_LET {
        sf_ol_pos[k] = t;
    } else {
        sf_oc_pos[k] = t;
    }
    return 0;
}

// Class c's index: counts, offsets, then positions.
fn sf_ix_build(c: u64) -> u64 {
    let n = t0_n_tok;
    if n >= MAX_TOK - 1 || c > 2 {
        fail_at(1, 0);
    }
    let bit = 1 << c;
    let s = 0;
    while s < SF_OC fuel SF_OC {
        sf_ix_setoff(c, s, 0);
        s = s + 1;
    }
    let t = 0;
    while t < n fuel MAX_TOK {
        if sf_tt_cls(t) & bit {
            let v = tok_val[t];
            if v >= SYM_CAP {
                fail_at(1, 0);
            }
            let k = sf_ix_off(c, v + 1);
            if k >= MAX_TOK {
                fail_at(1, 0);
            }
            sf_ix_setoff(c, v + 1, k + 1);
        }
        t = t + 1;
    }
    s = 0;
    while s < SYM_CAP fuel SF_OC {
        let o = sf_ix_off(c, s) + sf_ix_off(c, s + 1);
        if o > MAX_TOK {
            fail_at(1, 0);
        }
        sf_ix_setoff(c, s + 1, o);
        sf_oc_cur[s] = sf_ix_off(c, s);
        s = s + 1;
    }
    t = 0;
    while t < n fuel MAX_TOK {
        if sf_tt_cls(t) & bit {
            let v = tok_val[t];
            if v >= SYM_CAP {
                fail_at(1, 0);
            }
            let k = sf_oc_cur[v];
            sf_ix_set(c, k, t);
            if k >= MAX_TOK {
                fail_at(1, 0);
            }
            sf_oc_cur[v] = k + 1;
        }
        t = t + 1;
    }
    return 0;
}

// The index in class c's positions of symbol s's first position at or
// after t (sf_ix_end(c, s) when none).
@total fn sf_ix_lb(c: u64, s: u64, t: u64) -> u64 {
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    let lo = sf_ix_off(c, s);
    let hi = sf_ix_off(c, s + 1);
    let q = 0;
    while lo < hi && q < 64 fuel 64 {
        q = q + 1;
        if lo >= MAX_TOK || hi > MAX_TOK {
            fail_at(1, 0);
        }
        let mid = (lo + hi) / 2;
        if sf_ix_at(c, mid) < t {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    return lo;
}

// The end of symbol s's positions in class c's index.
@total fn sf_ix_end(c: u64, s: u64) -> u64 {
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    return sf_ix_off(c, s + 1);
}

// Whether class c holds a position of symbol s in [a, b).
@total fn sf_ix_any(c: u64, s: u64, a: u64, b: u64) -> u64 {
    let k = sf_ix_lb(c, s, a);
    return k < sf_ix_end(c, s) && sf_ix_at(c, k) < b;
}

// The brace, bracket or paren matching the opener at t.
@total fn sf_match(t: u64) -> u64 {
    if t >= MAX_TOK {
        fail_at(1, 0);
    }
    if sf_tt_ok != 0 && t < t0_n_tok && tok_kind[t] == TK_P {
        let o = tok_val[t];
        if o == P_LP || o == P_LS || o == P_LB {
            let r = sf_mt[t];
            if r > t0_n_tok {
                fail_at(1, 0);
            }
            return r;
        }
    }
    let open = tok_val[t];
    let close = P_RB;
    if open == P_LP {
        close = P_RP;
    } else if open == P_LS {
        close = P_RS;
    }
    let d = 0;
    let j = t;
    while j < t0_n_tok fuel MAX_TOK {
        if sf_isp(j, open) {
            if d >= MAX_TOK {
                fail_at(1, 0);
            }
            d = d + 1;
        } else if sf_isp(j, close) {
            if d == 0 {
                fail_at(1, 0);
            }
            d = d - 1;
            if d == 0 {
                return j;
            }
        }
        j = j + 1;
    }
    return j;
}

@total fn sf_find_p(t: u64, p: u64) -> u64 {
    let j = t;
    while j < t0_n_tok && !sf_isp(j, p) fuel MAX_TOK {
        j = j + 1;
    }
    return j;
}

@total fn sf_find_kw(t: u64, s: u64) -> u64 {
    // Symbol s's first position at or after t (SF_IX_ALL).
    if sf_tt_ok != 0 && s < SYM_CAP && t < t0_n_tok {
        let k = sf_ix_lb(SF_IX_ALL, s, t);
        if k < sf_ix_end(SF_IX_ALL, s) {
            return sf_ix_at(SF_IX_ALL, k);
        }
        return t0_n_tok;
    }
    let j = t;
    while j < t0_n_tok && !sf_iskw(j, s) fuel MAX_TOK {
        j = j + 1;
    }
    return j;
}

@total fn sf_has_kw(s: u64, e: u64, k: u64) -> u64 {
    return sf_find_kw(s, k) < e;
}

// Skip a type: [ ... ] or one name.
@total fn sf_skip_ty() -> u64 {
    if tk_is_p(P_LS) {
        tp = sf_match(tp) + 1;
        return 0;
    }
    let t = tp;
    if t >= MAX_TOK {
        fail_at(1, 0);
    }
    tp = t + 1;
    return 0;
}

// A call to a program function (a pre-seed intrinsic's name always means
// the intrinsic, as gen_call has it).
@total fn sf_user(n: u64) -> u64 {
    if n >= SYM_CAP {
        fail_at(1, 0);
    }
    return fn_def[n] != 0 && (n < S_EXIT || n > S_BUFADDR);
}

// Whether symbol s, used at token u, names a const there: function i
// (sf_gi) has no parameter s, and no let of s (or "s:") in a block still
// open at u. A let's own initializer counts as shadowed; a let in a block
// closed before u, or after u, does not shadow it (tl0's lets are
// block-scoped and sequential).
var sf_gi: u64;
fn sf_const_at(s: u64, u: u64) -> u64 {
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    if cn_def[s] == 0 {
        return 0;
    }
    let t = fl_tok[sf_gi];
    let b = sf_bs[sf_gi];
    if b > MAX_TOK {
        fail_at(1, 0);
    }
    while t < b fuel MAX_TOK {
        if sf_tk(t) == TK_IDENT && sf_tv(t) == s && sf_isp(t + 1, P_COLON) {
            return 0;
        }
        t = t + 1;
    }
    // d: brace depth at t; sh: the depth of the outermost open shadow, 0
    // when none is open.
    let d = 0;
    let sh = 0;
    while t < u fuel MAX_TOK {
        if sf_isp(t, P_LB) {
            if d >= T0_U64_MAX {
                fail_at(1, 0);
            }
            d = d + 1;
        } else if sf_isp(t, P_RB) {
            if sh == d {
                sh = 0;
            }
            if d > 0 {
                d = d - 1;
            }
        } else if sh == 0 && sf_tk(t) == TK_IDENT && sf_tv(t) == s && (sf_isp(t + 1, P_COLON) || sf_iskw(sf_csub(t, 1), S_LET)) {
            sh = d;
            if sh == 0 {
                return 0;
            }
        }
        t = t + 1;
    }
    return sh == 0;
}

// Whether the call at token t allocates: arena_alloc, arena_reserve, mmap,
// or a syscall6 whose number is not a literal (or an unshadowed const)
// other than mmap (9), brk (12) or mremap (25).
fn sf_alloc_at(t: u64) -> u64 {
    if t >= MAX_TOK {
        fail_at(1, 0);
    }
    sf_amap = 0;
    let n = tok_val[t];
    if sf_user(n) {
        return 0;
    }
    if n == S_ARENA || n == S_MMAP || n == S_ARENA_RESERVE {
        return 1;
    }
    if n == S_SYSCALL6 {
        if t >= MAX_TOK - 2 {
            fail_at(1, 0);
        }
        let v = tok_val[t + 2];
        let lit = tok_kind[t + 2] == TK_NUM;
        if tok_kind[t + 2] == TK_IDENT && sf_const_at(v, t + 2) {
            if v >= SYM_CAP {
                fail_at(1, 0);
            }
            v = cn_val[v];
            lit = 1;
        }
        if lit && v == 9 && sf_isp(t + 3, P_COMMA) && (sf_mmap_fixed(t) || sf_mmap_unmapped(t)) {
            sf_amap = 1;
            return 0;
        }
        return !(lit && sf_isp(t + 3, P_COMMA) && v != 9 && v != 12 && v != 25);
    }
    return 0;
}

// Whether the syscall6(9, ...) at t is MAP_FIXED (flags, its fifth
// argument, a literal with 0x10): it replaces pages of a mapping already
// made, so the address space does not grow.
fn sf_mmap_fixed(t: u64) -> u64 {
    let j = t + 2;
    let a = 0;
    let e = sf_match(t + 1);
    if e > MAX_TOK {
        fail_at(1, 0);
    }
    let steps = 0;
    while steps < MAX_TOK && j < e && a < 4 fuel MAX_TOK {
        steps = steps + 1;
        if sf_isp(j, P_LP) {
            j = sf_match(j);
        } else if sf_isp(j, P_COMMA) {
            a = a + 1;
        }
        j = j + 1;
    }
    return a == 4 && sf_tk(j) == TK_NUM && sf_isp(j + 1, P_COMMA) && (sf_tv(j) & 16) != 0;
}

// Whether the "x = syscall6(9, ...)" at t has its x unmapped
// (syscall6(11, x, ...)) in the same function: a transient mapping.
fn sf_mmap_unmapped(t: u64) -> u64 {
    if !(sf_isp(sf_csub(t, 1), P_EQ) && sf_tk(sf_csub(t, 2)) == TK_IDENT) {
        return 0;
    }
    let x = sf_tv(sf_csub(t, 2));
    let j = sf_bs[sf_gi];
    let je = sf_be[sf_gi];
    if je > MAX_TOK {
        fail_at(1, 0);
    }
    while j < je fuel MAX_TOK {
        if sf_tk(j) == TK_IDENT && sf_tv(j) == S_SYSCALL6 && sf_isp(j + 1, P_LP) && sf_tk(j + 2) == TK_NUM && sf_tv(j + 2) == 11 && sf_isp(j + 3, P_COMMA) && sf_tk(j + 4) == TK_IDENT && sf_tv(j + 4) == x && sf_isp(j + 5, P_COMMA) {
            return 1;
        }
        j = j + 1;
    }
    return 0;
}

// ---- the call graph ----

fn sf_alloc_at_in(i: u64, t: u64) -> u64 {
    sf_gi = i;
    return sf_alloc_at(t);
}

// Whether the call at t in function i maps or allocates at all: sf_alloc_at's
// sites and the mappings it lets through (MAP_FIXED, unmapped in the same
// function), which still map pages where they run.
fn sf_alloc_any(i: u64, t: u64) -> u64 {
    if sf_alloc_at_in(i, t) {
        return 1;
    }
    return sf_amap != 0;
}

// Global mod summaries (sf_mods): per function, the scalar globals a call
// of it may store ("g = ..." in it or in any function it reaches), as a
// bitset over the globals stored anywhere (sf_gix: bit + 1), or sf_mall
// when it reaches call2, a global past sf_ncap, or the fixpoint did not
// settle. A call puts back to their range only the tracked globals its
// callee may store (sf_gh_call). Two scans: the first numbers the stored
// globals (sizing sf_gw), the second sets the bits.
fn sf_mods() -> u64 {
    if n_fl > SF_FN {
        t0_lim(7);
    }
    let i = 0;
    while i < n_fl fuel SF_FN {
        sf_mall[i] = 0;
        let t = sf_bs[i];
        let e = sf_be[i];
        if t == 0 || e >= MAX_TOK - 1 {
            sf_mall[i] = 1;
            t = e;
        }
        while t < e fuel MAX_TOK {
            if tok_kind[t] == TK_IDENT {
                let s = tok_val[t];
                if s >= SYM_CAP {
                    fail_at(1, 0);
                }
                if s == S_CALL2 {
                    if sf_c2a[sf_fs(i)] == 0 {
                        sf_mall[i] = 1;
                    }
                } else if sf_isp(t + 1, P_EQ) && !sf_isp(sf_csub(t, 1), P_DOT) && sf_gscalar(s) {
                    if sf_gix[s] == 0 && sf_ngi < SF_NG {
                        sf_ngi = sf_ngi + 1;
                        sf_gix[s] = sf_ngi;
                    }
                }
            }
            t = t + 1;
        }
        i = i + 1;
    }
    let gw = (sf_ngi + 63) / 64;
    if n_fl != 0 && gw > SF_MBW / n_fl {
        gw = SF_MBW / n_fl;
    }
    sf_gw = gw;
    sf_ncap = gw * 64;
    i = 0;
    while i < n_fl fuel SF_FN {
        let r = i * gw;
        if r + gw > SF_MBW {
            fail_at(1, 0);
        }
        let w = 0;
        while w < gw fuel SF_MBW {
            let x = r + w;
            if x >= SF_MBW {
                fail_at(1, 0);
            }
            sf_mb[x] = 0;
            w = w + 1;
        }
        let t = sf_bs[i];
        let e = sf_be[i];
        if t == 0 || e >= MAX_TOK - 1 {
            t = e;
        }
        while t < e fuel MAX_TOK {
            if tok_kind[t] == TK_IDENT {
                let s = tok_val[t];
                if s >= SYM_CAP {
                    fail_at(1, 0);
                }
                if s != S_CALL2 && sf_isp(t + 1, P_EQ) && !sf_isp(sf_csub(t, 1), P_DOT) && sf_gscalar(s) {
                    let b = sf_gix[s];
                    if b == 0 || b > sf_ncap {
                        sf_mall[i] = 1;
                    } else {
                        let x = r + (b - 1) / 64;
                        if x >= SF_MBW {
                            fail_at(1, 0);
                        }
                        sf_mb[x] = sf_mb[x] | (1 << ((b - 1) % 64));
                    }
                }
            }
            t = t + 1;
        }
        i = i + 1;
    }
    let pass = 0;
    let changed = 1;
    while changed && pass < SF_MPASS fuel SF_MPASS {
        changed = 0;
        pass = pass + 1;
        i = 0;
        while i < n_fl fuel SF_FN {
            let k = sf_ef[i];
            let ke = sf_eend(i);
            while k < ke fuel SF_MAXE {
                let j = sf_edge[k];
                if j >= SF_FN {
                    fail_at(1, 0);
                }
                if sf_mall[j] && sf_mall[i] == 0 {
                    sf_mall[i] = 1;
                    changed = 1;
                }
                let ri = i * gw;
                let rj = j * gw;
                if ri + gw > SF_MBW || rj + gw > SF_MBW {
                    fail_at(1, 0);
                }
                let w = 0;
                while w < gw && sf_mall[i] == 0 fuel SF_MBW {
                    let xi = ri + w;
                    let xj = rj + w;
                    if xi >= SF_MBW || xj >= SF_MBW {
                        fail_at(1, 0);
                    }
                    let a = sf_mb[xi];
                    let o = a | sf_mb[xj];
                    if o != a {
                        sf_mb[xi] = o;
                        changed = 1;
                    }
                    w = w + 1;
                }
                k = k + 1;
            }
            i = i + 1;
        }
    }
    if changed {
        i = 0;
        while i < n_fl fuel SF_FN {
            sf_mall[i] = 1;
            i = i + 1;
        }
    }
    sf_mok = 1;
    return 0;
}

// 1 when the walked function carries @modifies_assumed.
fn sf_c2cur() -> u64 {
    let c = sf_cur;
    if c >= MAX_FN {
        return 0;
    }
    let f = fl_sym[c];
    if f >= SYM_CAP {
        return 0;
    }
    return sf_c2a[f];
}

// A call of n: the tracked globals it may store go back to their range.
fn sf_gh_call(n: u64) -> u64 {
    if n >= SYM_CAP {
        fail_at(1, 0);
    }
    if n == S_CALL2 && sf_mok != 0 && sf_c2cur() != 0 {
        return 0;
    }
    if sf_mok == 0 || n == S_CALL2 || sf_fi[n] == 0 {
        return sf_gh();
    }
    let j = sf_fn_of(n);
    if j >= SF_FN {
        fail_at(1, 0);
    }
    let all = sf_mall[j];
    if all && es_ens[n] == 0 {
        return sf_gh();
    }
    // A global the callee's @ensures keeps (g == old(g)) keeps its facts.
    let i = 0;
    while i < sf_ngl fuel SF_GL {
        let g = sf_gls[i];
        if g >= SYM_CAP {
            fail_at(1, 0);
        }
        let b = sf_gix[g];
        if sf_loc[g] == 3 && (b != 0 || all) && es_keeps(j, g) == 0 {
            let hit = all;
            if hit == 0 && b != 0 && b <= sf_ncap {
                let bi = b - 1;
                let x = j * sf_gw + bi / 64;
                if x >= SF_MBW {
                    fail_at(1, 0);
                }
                hit = ((sf_mb[x] >> (bi % 64)) & 1) != 0;
            }
            if hit {
                sf_set(g, 3, 0, sf_ghi(g));
                let ic2 = sf_ver[g];
                if ic2 >= T0_U64_MAX {
                    fail_at(1, 0);
                }
                sf_ver[g] = ic2 + 1;
            }
        }
        i = i + 1;
    }
    return 0;
}

// The calls in tokens a..b: the tracked globals any of them may store go
// back to their range.
fn sf_gh_span(a: u64, b: u64) -> u64 {
    if b >= MAX_TOK - 1 {
        fail_at(1, 0);
    }
    es_mhavoc(a, b);
    let t = sf_nct(a);
    let q = 0;
    while t < b && q < MAX_TOK fuel MAX_TOK {
        q = q + 1;
        if tok_kind[t] == TK_IDENT && sf_isp(t + 1, P_LP) {
            let s = tok_val[t];
            if s >= SYM_CAP {
                fail_at(1, 0);
            }
            if sf_user(s) || s == S_CALL2 {
                sf_gh_call(s);
            }
        }
        t = sf_nct(t + 1);
    }
    return 0;
}

fn sf_graph() -> u64 {
    if n_fl > SF_FN {
        t0_lim(7);
    }
    let i = 0;
    while i < n_fl fuel SF_FN {
        sf_fi[sf_fs(i)] = i + 1;
        i = i + 1;
    }
    i = 0;
    while i < n_fl fuel SF_FN {
        sf_bs[i] = sf_find_p(fl_tok[i], P_LB);
        sf_be[i] = sf_match(sf_bs[i]);
        i = i + 1;
    }
    i = 0;
    while i < n_fl fuel SF_FN {
        let t = sf_find_p(fl_tok[i], P_LB);
        sf_bs[i] = t;
        sf_ef[i] = sf_ne;
        let e = sf_match(t);
        sf_be[i] = e;
        sf_ors[i] = 0;
        sf_ore[i] = 0;
        if sf_once[sf_fs(i)] != 0 {
            sf_once_region(i, t, e);
        }
        sf_guard_scan(i, t, e);
        while t < e fuel MAX_TOK {
            if tok_kind[t] == TK_IDENT && sf_isp(t + 1, P_LP) {
                let s = tok_val[t];
                let once = (t >= sf_ors[i] && t < sf_ore[i]) || sf_tgb[t] != 0;
                if sf_mal0[i] == 0 && !sf_user(s) && sf_alloc_any(i, t) {
                    sf_mal0[i] = 1;
                }
                if sf_user(s) {
                    if sf_ne == SF_MAXE {
                        t0_lim(16);
                    }
                    if s >= SYM_CAP {
                        fail_at(1, 0);
                    }
                    sf_edge[sf_ne] = sf_fn_of(s);
                    sf_eon[sf_ne] = once;
                    sf_ne = sf_ne + 1;
                } else if sf_dal[i] == 0 && once == 0 && sf_alloc_at_in(i, t) {
                    let tln = sf_tl(t);
                    if tln >= T0_U64_MAX {
                        fail_at(1, 0);
                    }
                    sf_dal[i] = tln + 1;
                }
            }
            t = t + 1;
        }
        let ne = sf_ne;
        let ef0 = sf_ef[i];
        if ne < ef0 {
            fail_at(1, 0);
        }
        sf_en[i] = ne - ef0;
        i = i + 1;
    }
    return 0;
}

// @once fn i (body tokens [b, e]): its body opens with a guard on a
// global scalar var G, either "if G == 1 { return ...; }" or
// "if G != 0 { return ...; }" (the region is the rest of the body), or
// "if G == 0 { ... }" (the region is that block); no else. Allocation and
// calls in the region are not run-phase reach (@run, 61): G's every
// assignment in the program is in the region and sets it nonzero (1 for
// "== 1"; a nonzero literal or an allocation result otherwise), and the
// region sets G on every path to its exit before anything can enter it
// again: a top-level statement "G = ...;" of the region, with no return
// before it and no call before it that can reach the function
// (sf_once_reach), so the region runs at most once. A body of another
// shape, G a parameter or local, or no such set, is 73.
fn sf_once_region(i: u64, b: u64, e: u64) -> u64 {
    if b >= MAX_TOK {
        fail_at(1, 0);
    }
    let t = b + 1;
    if i >= MAX_FN {
        fail_at(1, 0);
    }
    let line = sf_tl(fl_tok[i]);
    if !sf_iskw(t, S_IF) || sf_tk(t + 1) != TK_IDENT || sf_tk(t + 3) != TK_NUM || !sf_isp(t + 4, P_LB) {
        return sf_viol(73, line);
    }
    if t >= MAX_TOK - 1 {
        fail_at(1, 0);
    }
    let g = tok_val[t + 1];
    if t >= MAX_TOK - 3 {
        fail_at(1, 0);
    }
    let v = tok_val[t + 3];
    if g >= SYM_CAP {
        fail_at(1, 0);
    }
    if gv_def[g] == 0 || sf_user(g) {
        return sf_viol(73, line);
    }
    let m = sf_match(t + 4);
    if sf_iskw(m + 1, S_ELSE) {
        return sf_viol(73, line);
    }
    if sf_isp(t + 2, P_EQEQ) && v == 0 {
        sf_ors[i] = t + 5;
        sf_ore[i] = m;
        sf_ogv[i] = SF_NONE;
    } else if (sf_isp(t + 2, P_EQEQ) && v == 1) || (sf_isp(t + 2, P_NE) && v == 0) {
        // The guard block is one return statement.
        if !sf_iskw(t + 5, S_RETURN) || sf_find_p(t + 5, P_SEMI) != sf_csub(m, 1) {
            return sf_viol(73, line);
        }
        sf_ors[i] = m + 1;
        sf_ore[i] = e;
        sf_ogv[i] = SF_NONE;
        if sf_isp(t + 2, P_EQEQ) {
            sf_ogv[i] = 1;
        }
    } else {
        return sf_viol(73, line);
    }
    // G is not a parameter or a local.
    let j = fl_tok[i];
    while j < e fuel MAX_TOK {
        if sf_tk(j) == TK_IDENT && sf_tv(j) == g && (j < b || sf_iskw(sf_csub(j, 1), S_LET)) {
            return sf_viol(73, line);
        }
        j = j + 1;
    }
    // The set of G dominates the region's exit.
    let rs = sf_ors[i];
    let d = 0;
    let sp = SF_NONE;
    j = rs;
    let jo = sf_ore[i];
    if jo > MAX_TOK {
        fail_at(1, 0);
    }
    while j < jo && sp == SF_NONE fuel MAX_TOK {
        if sf_isp(j, P_LB) {
            if d >= T0_U64_MAX {
                fail_at(1, 0);
            }
            d = d + 1;
        } else if sf_isp(j, P_RB) {
            if d == 0 {
                fail_at(1, 0);
            }
            d = d - 1;
        } else if sf_iskw(j, S_RETURN) {
            return sf_viol(73, line);
        } else if d == 0 && sf_tk(j) == TK_IDENT && sf_tv(j) == g && sf_isp(j + 1, P_EQ) && (j == rs || sf_isp(sf_csub(j, 1), P_SEMI) || sf_isp(sf_csub(j, 1), P_RB)) {
            sp = j;
        }
        j = j + 1;
    }
    if sp == SF_NONE {
        return sf_viol(73, line);
    }
    sf_osp[i] = sp;
    sf_ogs[i] = g + 1;
    sf_og[g] = sf_og[g] | 1;
    if sf_ogv[i] == 1 {
        sf_og[g] = sf_og[g] | 2;
    }
    return 0;
}

// Whether function a reaches function f in the call graph (a itself
// included), over every edge.
fn sf_reaches(a: u64, f: u64) -> u64 {
    let c_oep = sf_oep;
    if c_oep >= T0_U64_MAX {
        fail_at(1, 0);
    }
    sf_oep = c_oep + 1;
    if a >= SF_FN {
        fail_at(1, 0);
    }
    sf_ovis[a] = sf_oep;
    sf_oq[0] = a;
    let n = 1;
    let h = 0;
    while h < n && h < SF_FN fuel SF_FN {
        let x = sf_oq[h];
        if x == f {
            return 1;
        }
        if x >= SF_FN {
            fail_at(1, 0);
        }
        let k = sf_ef[x];
        let k_end = sf_eend(x);
        while k < k_end fuel SF_MAXE {
            let y = sf_edge[k];
            if y >= SF_FN {
                fail_at(1, 0);
            }
            if sf_ovis[y] != sf_oep {
                sf_ovis[y] = sf_oep;
                if n >= SF_FN {
                    fail_at(1, 0);
                }
                sf_oq[n] = y;
                if n >= T0_U64_MAX {
                    fail_at(1, 0);
                }
                n = n + 1;
            }
            k = k + 1;
        }
        h = h + 1;
    }
    return 0;
}

// No call in an @once region before its set of G reaches the function
// (73): such a call could enter the region again while G is still 0.
fn sf_once_reach() -> u64 {
    let i = 0;
    while i < n_fl fuel SF_FN {
        if sf_ogs[i] != 0 {
            let t = sf_ors[i];
            let te = sf_osp[i];
            if te > MAX_TOK {
                fail_at(1, 0);
            }
            while t < te fuel MAX_TOK {
                if sf_tk(t) == TK_IDENT && sf_isp(t + 1, P_LP) && sf_user(sf_tv(t)) && sf_reaches(sf_fn_of(sf_ts(t)), i) {
                    sf_viol(73, sf_tl(t));
                }
                t = t + 1;
            }
        }
        i = i + 1;
    }
    return 0;
}

// The closing brace of the innermost block around token t of function i
// (the body's for a parameter): where a local declared at t goes out of
// scope.
fn sf_scope_end(i: u64, t: u64) -> u64 {
    if t < sf_bs[i] {
        return sf_be[i];
    }
    let d = 0;
    let j = t;
    if j > MAX_TOK {
        fail_at(1, 0);
    }
    let jb = sf_bs[i];
    while j > jb fuel MAX_TOK {
        j = j - 1;
        if sf_isp(j, P_RB) {
            if d >= T0_U64_MAX {
                fail_at(1, 0);
            }
            d = d + 1;
        } else if sf_isp(j, P_LB) {
            if d == 0 {
                return sf_match(j);
            }
            d = d - 1;
        }
    }
    return sf_be[i];
}

// Whether user function f returns fresh memory (never 0): its body is
// "return A(...);" or opens with "let x = A(...);" and returns only x, x
// never assigned again, A an allocation (arena_alloc traps rather than
// return 0; mmap's error is a nonzero word too).
fn sf_fresh(f: u64) -> u64 {
    if !sf_user(f) {
        return 0;
    }
    if f >= SYM_CAP {
        fail_at(1, 0);
    }
    let i = sf_fn_of(f);
    let bs0 = sf_bs[i];
    if bs0 >= MAX_TOK {
        fail_at(1, 0);
    }
    let t = bs0 + 1;
    let e = sf_be[i];
    if sf_iskw(t, S_RETURN) {
        if t >= MAX_TOK - 1 {
            fail_at(1, 0);
        }
        return tok_kind[t + 1] == TK_IDENT && sf_isp(t + 2, P_LP) && sf_alloc_at(t + 1) && sf_isp(sf_match(t + 2) + 1, P_SEMI) && sf_isp(sf_match(t + 2) + 2, P_RB) && sf_match(t + 2) + 2 == e;
    }
    if !(sf_iskw(t, S_LET) && sf_tk(sf_cadd(t, 1)) == TK_IDENT && sf_isp(sf_cadd(t, 2), P_EQ) && sf_tk(sf_cadd(t, 3)) == TK_IDENT && sf_isp(sf_cadd(t, 4), P_LP) && sf_alloc_at(sf_cadd(t, 3))) {
        return 0;
    }
    if t >= MAX_TOK - 1 {
        fail_at(1, 0);
    }
    let x = tok_val[t + 1];
    let j = sf_match(t + 4) + 2;
    let rets = 0;
    while j < e fuel MAX_TOK {
        if sf_iskw(j, S_RETURN) {
            if !(sf_tk(j + 1) == TK_IDENT && sf_tv(j + 1) == x && sf_isp(j + 2, P_SEMI)) {
                return 0;
            }
            if rets >= T0_U64_MAX {
                fail_at(1, 0);
            }
            rets = rets + 1;
        }
        if tok_kind[j] == TK_IDENT && tok_val[j] == x && sf_isp(j + 1, P_EQ) {
            return 0;
        }
        j = j + 1;
    }
    return rets > 0;
}

// Every assignment to an @once guard var G (a local or parameter of the
// same name, to its block's end, aside): inside the region of an @once function guarded on G,
// and setting it nonzero, to 1 when some guard tests "G == 1" (73). Every
// @once function's region assigns its G.
fn sf_once_assigns() -> u64 {
    let i = 0;
    while i < n_fl fuel SF_FN {
        let t = fl_tok[i];
        let e = sf_be[i];
        while t < e fuel MAX_TOK {
            let g = 0;
            if sf_tk(t) == TK_IDENT {
                g = sf_ts(t);
            }
            if sf_tk(t) == TK_IDENT && sf_og[g] != 0 {
                if t < sf_bs[i] || sf_iskw(sf_csub(t, 1), S_LET) {
                    if g >= SYM_CAP {
                        fail_at(1, 0);
                    }
                    sf_shf[g] = i + 1;
                    sf_shp[g] = t;
                    sf_she[g] = sf_scope_end(i, t);
                } else if sf_isp(t + 1, P_EQ) && !(sf_shf[g] == i + 1 && t > sf_shp[g] && t < sf_she[g]) {
                    let r = t + 2;
                    let ok = t >= sf_ors[i] && t < sf_ore[i] && sf_ogs[i] == g + 1;
                    if g >= SYM_CAP {
                        fail_at(1, 0);
                    }
                    if (sf_og[g] & 2) != 0 {
                        ok = ok && sf_tk(r) == TK_NUM && sf_tv(r) == 1 && sf_isp(r + 1, P_SEMI);
                    } else {
                        if r >= MAX_TOK {
                            fail_at(1, 0);
                        }
                        let lit = tok_kind[r] == TK_NUM && tok_val[r] != 0 && sf_isp(r + 1, P_SEMI);
                        let al = tok_kind[r] == TK_IDENT && sf_isp(r + 1, P_LP) && (sf_alloc_at(r) || sf_fresh(tok_val[r])) && sf_isp(sf_match(r + 1) + 1, P_SEMI);
                        ok = ok && (lit || al);
                    }
                    if ok {
                        sf_oset[i] = 1;
                    } else {
                        sf_viol(73, tok_line[t]);
                    }
                }
            }
            t = t + 1;
        }
        i = i + 1;
    }
    i = 0;
    while i < n_fl fuel SF_FN {
        if sf_ogs[i] != 0 && sf_oset[i] == 0 {
            sf_viol(73, sf_tl(fl_tok[i]));
        }
        i = i + 1;
    }
    return 0;
}


// ---- high-water and first-use blocks ----
//
// An allocation (or a call of a function whose own body allocates, or
// calls a fresh allocation wrapper such as nd_mmap) inside
// "if T || T ... { ... }" where every
// term T is "P == 0", "P < X" or "X > P", P a global var or a global
// array's element (A[k], k one token), and the block assigns that P (an
// allocation, a fresh function's result or a local
// made by one for "== 0"; anything but the literal 0 for "<"), is not
// run-phase allocation (61): it runs only on first use or when a request
// outgrows the capacity it recorded. Every assignment to such a var in the
// run phase reaches is then in such a block on it, or in an @once region
// (74).

// The place at token t: its var, else 0 (a global scalar g, or g[k]);
// sf_plk its index token or SF_NONE, sf_ple the token after it.
var sf_plk: u64;
var sf_ple: u64;
@total fn sf_place_at(t: u64) -> u64 {
    if t >= MAX_TOK {
        fail_at(1, 0);
    }
    if tok_kind[t] != TK_IDENT {
        return 0;
    }
    let v = tok_val[t];
    if v >= SYM_CAP {
        fail_at(1, 0);
    }
    if gv_def[v] == 0 || sf_user(v) {
        return 0;
    }
    if sf_isp(t + 1, P_LS) {
        if t >= MAX_TOK - 2 {
            fail_at(1, 0);
        }
        if !((tok_kind[t + 2] == TK_IDENT || tok_kind[t + 2] == TK_NUM) && sf_isp(t + 3, P_RS)) {
            return 0;
        }
        sf_plk = t + 2;
        sf_ple = t + 4;
        return tok_val[t];
    }
    sf_plk = SF_NONE;
    sf_ple = t + 1;
    return tok_val[t];
}

// Whether the places at a (index token ka) and b (kb) are the same.
@total fn sf_place_eq(a: u64, ka: u64, b: u64, kb: u64) -> u64 {
    if a >= MAX_TOK || b >= MAX_TOK {
        fail_at(1, 0);
    }
    if tok_val[a] != tok_val[b] {
        return 0;
    }
    if ka == SF_NONE || kb == SF_NONE {
        return ka == kb;
    }
    if ka >= MAX_TOK || kb >= MAX_TOK {
        fail_at(1, 0);
    }
    return tok_kind[ka] == tok_kind[kb] && tok_val[ka] == tok_val[kb];
}

// Whether the RHS at r (ending at ";") is fresh: an allocation or fresh function's result, or a local "let x = A(...)" of
// function i.
fn sf_rhs_fresh(i: u64, r: u64) -> u64 {
    if r >= MAX_TOK {
        fail_at(1, 0);
    }
    if tok_kind[r] == TK_IDENT && sf_isp(r + 1, P_LP) {
        return (sf_alloc_at(r) || sf_fresh(tok_val[r])) && sf_isp(sf_match(r + 1) + 1, P_SEMI);
    }
    if tok_kind[r] == TK_IDENT && sf_isp(r + 1, P_SEMI) {
        let j = sf_bs[i];
        while j < r fuel MAX_TOK {
            if sf_iskw(j, S_LET) && tok_val[j + 1] == tok_val[r] && sf_isp(j + 2, P_EQ) {
                if j >= MAX_TOK - 3 {
                    fail_at(1, 0);
                }
                return tok_kind[j + 3] == TK_IDENT && sf_isp(j + 4, P_LP) && (sf_alloc_at(j + 3) || sf_fresh(tok_val[j + 3])) && sf_isp(sf_match(j + 4) + 1, P_SEMI);
            }
            j = j + 1;
        }
    }
    return 0;
}

// Whether block [b, e] of function i assigns the place at p (index kp):
// fresh for a "== 0" term (z), not the literal 0 otherwise.
fn sf_blk_sets(i: u64, b: u64, e: u64, p: u64, kp: u64, z: u64) -> u64 {
    let j = b + 1;
    while j < e fuel MAX_TOK {
        if p >= MAX_TOK {
            fail_at(1, 0);
        }
        if sf_place_at(j) == tok_val[p] && sf_isp(sf_ple, P_EQ) && sf_place_eq(j, sf_plk, p, kp) {
            let r = sf_ple + 1;
            if z {
                if sf_rhs_fresh(i, r) {
                    return 1;
                }
            } else {
                if r >= MAX_TOK {
                    fail_at(1, 0);
                }
                if !(tok_kind[r] == TK_NUM && tok_val[r] == 0) {
                    return 1;
                }
            }
        }
        j = j + 1;
    }
    return 0;
}

// Whether condition term [s, e) is a guard that block [b, m] satisfies;
// sf_gp its place token.
var sf_gp: u64;
fn sf_term_guard(i: u64, s: u64, e: u64, b: u64, m: u64) -> u64 {
    if sf_place_at(s) != 0 {
        let k = sf_plk;
        let q = sf_ple;
        if sf_isp(q, P_EQEQ) && sf_tk(q + 1) == TK_NUM && sf_tv(q + 1) == 0 && q + 2 == e {
            sf_gp = s;
            sf_tgz = 1;
            return sf_blk_sets(i, b, m, s, k, 1);
        }
        if sf_isp(q, P_LT) && q + 1 < e {
            sf_gp = s;
            sf_tgz = 0;
            return sf_blk_sets(i, b, m, s, k, 0);
        }
    }
    // X > P: P is the term's last place.
    if e == 0 {
        fail_at(1, 0);
    }
    let j = e - 1;
    if sf_isp(j, P_RS) && j >= s + 3 {
        j = j - 3;
    }
    if j > s + 1 && sf_isp(j - 1, P_GT) && sf_place_at(j) != 0 && sf_ple == e {
        sf_gp = j;
        sf_tgz = 0;
        return sf_blk_sets(i, b, m, j, sf_plk, 0);
    }
    return 0;
}

// The last term sf_term_guard accepted was "P == 0" (1) or a capacity (0).
var sf_tgz: u64;

// Guarded blocks: per token whether it is in one (2 when the block is its
// function's first statement and every term is "P == 0": a first-use
// block that runs on the function's first call, as an @once region does),
// and the list of them (var, first token, last token).
var sf_tgb: [u8; MAX_TOK];
var sf_gbv: [u64; SF_GB];
var sf_gbs: [u64; SF_GB];
var sf_gbe: [u64; SF_GB];
@capacity(SF_GB, drop) var sf_ngb: u64;
var sf_gvar: [u8; SYM_CAP];

// Whether block [b, m] calls an allocation or a user function that
// allocates directly.
fn sf_blk_allocs(i: u64, b: u64, m: u64) -> u64 {
    // sf_nct steps forward, so q never reaches MAX_TOK first.
    let j = sf_nct(b);
    let q = 0;
    while j < m && j < MAX_TOK && q < MAX_TOK fuel MAX_TOK {
        q = q + 1;
        if tok_kind[j] == TK_IDENT && sf_isp(j + 1, P_LP) {
            if sf_user(tok_val[j]) {
                let v = tok_val[j];
                if v >= SYM_CAP {
                    fail_at(1, 0);
                }
                let fi = sf_fi[v];
                if fi == 0 {
                    fail_at(1, 0);
                }
                if sf_fn_allocs(fi - 1) {
                    return 1;
                }
            } else if sf_alloc_at_in(i, j) {
                return 1;
            }
        }
        j = sf_nct(j + 1);
    }
    return 0;
}

// Whether function f's own body calls an allocation, or a fresh user
// function (sf_fresh: an allocation wrapper such as node/hex.tl's nd_mmap,
// which @total code calls instead of the intrinsic), cached in sf_dalc:
// 1 no, 2 yes.
var sf_dalc: [u8; SF_FN];
fn sf_fn_allocs(f: u64) -> u64 {
    if f >= SF_FN {
        fail_at(1, 0);
    }
    if sf_dalc[f] == 0 {
        sf_dalc[f] = 1;
        let j = sf_bs[f];
        let e = sf_be[f];
        if e > MAX_TOK {
            fail_at(1, 0);
        }
        while j < e fuel MAX_TOK {
            if tok_kind[j] == TK_IDENT && sf_isp(j + 1, P_LP) && !sf_user(tok_val[j]) && sf_alloc_at_in(f, j) {
                sf_dalc[f] = 2;
                return 1;
            }
            if tok_kind[j] == TK_IDENT && sf_isp(j + 1, P_LP) && sf_user(tok_val[j]) && sf_fresh(tok_val[j]) {
                sf_dalc[f] = 2;
                return 1;
            }
            j = j + 1;
        }
    }
    return sf_dalc[f] == 2;
}

// Mark function i's guarded blocks (body [b, e]).
fn sf_guard_scan(i: u64, b: u64, e: u64) -> u64 {
    let t = b;
    while t < e fuel MAX_TOK {
        if sf_iskw(t, S_IF) {
            let c = t + 1;
            let lb = c;
            if e > MAX_TOK {
                fail_at(1, 0);
            }
            let steps = 0;
            while steps < MAX_TOK && lb < e && !sf_isp(lb, P_LB) fuel MAX_TOK {
                steps = steps + 1;
                if sf_isp(lb, P_LP) || sf_isp(lb, P_LS) {
                    lb = sf_match(lb);
                }
                lb = lb + 1;
            }
            let m = sf_match(lb);
            if lb < e && sf_blk_allocs(i, lb, m) {
                // Every || term a guard, on vars recorded at the end.
                let ok = 1;
                let allz = 1;
                let s = c;
                let n0 = sf_ngb;
                let j = c;
                if lb >= MAX_TOK {
                    fail_at(1, 0);
                }
                let steps = 0;
                while steps < MAX_TOK && j <= lb && ok fuel MAX_TOK {
                    steps = steps + 1;
                    if sf_isp(j, P_LP) || sf_isp(j, P_LS) {
                        j = sf_match(j);
                    } else if sf_isp(j, P_ANDAND) {
                        ok = 0;
                    } else if sf_isp(j, P_OROR) || j == lb {
                        if sf_term_guard(i, s, j, lb, m) && sf_ngb < SF_GB {
                            sf_gbv[sf_ngb] = sf_tv(sf_gp);
                            sf_ngb = sf_ngb + 1;
                            if sf_tgz == 0 {
                                allz = 0;
                            }
                        } else {
                            ok = 0;
                        }
                        s = j + 1;
                    }
                    j = j + 1;
                }
                if ok {
                    let q = n0;
                    while q < sf_ngb fuel SF_GB {
                        sf_gbs[q] = lb;
                        sf_gbe[q] = m;
                        let gv = sf_gbv[q];
                        if gv >= SYM_CAP {
                            fail_at(1, 0);
                        }
                        sf_gvar[gv] = 1;
                        q = q + 1;
                    }
                    let first = allz && t > b && t - b == 1;
                    let k = lb;
                    while k < m fuel MAX_TOK {
                        if first {
                            sf_tgb[k] = 2;
                        } else {
                            sf_tgb[k] = 1;
                        }
                        k = k + 1;
                    }
                } else {
                    sf_ngb = n0;
                }
            }
        }
        t = t + 1;
    }
    return 0;
}

// Every assignment to a guarded block's var in a run-reachable function
// (a local of its name, to its block's end, aside): in a guarded block on it or an @once
// region (74).
// A @rec function's depth is its first parameter as the caller passed it:
// the body never declares a local of its name or assigns it (69), so the
// `depth - 1` at each call around the cycle is the parameter's.
@total fn sf_rec_p0_fixed(bs: u64, be: u64) -> u64 {
    if bs == 0 || be >= MAX_TOK {
        fail_at(1, 0);
    }
    let t = bs;
    while t < be fuel MAX_TOK {
        if tok_kind[t] == TK_IDENT && tok_val[t] == sf_p0 && !sf_isp(t - 1, P_DOT) {
            if sf_iskw(t - 1, S_LET) || sf_isp(t + 1, P_EQ) {
                sf_viol(69, tok_line[t]);
            }
        }
        t = t + 1;
    }
    return 0;
}

fn sf_guard_assigns() -> u64 {
    let i = 0;
    while i < n_fl fuel SF_FN {
        let t = sf_bs[i];
        let e = sf_be[i];
        while t < e fuel MAX_TOK {
            let g = 0;
            if sf_tk(t) == TK_IDENT {
                g = sf_ts(t);
            }
            if sf_tk(t) == TK_IDENT && sf_gvar[g] != 0 && sf_iskw(sf_csub(t, 1), S_LET) {
                if g >= SYM_CAP {
                    fail_at(1, 0);
                }
                sf_shf[g] = i + 1;
                sf_shp[g] = t;
                sf_she[g] = sf_scope_end(i, t);
            } else if sf_rr[i] != 0 && sf_tk(t) == TK_IDENT && sf_gvar[g] != 0 && !(sf_shf[g] == i + 1 && t > sf_shp[g] && t < sf_she[g]) && sf_place_at(t) != 0 && sf_isp(sf_ple, P_EQ) {
                let ok = t >= sf_ors[i] && t < sf_ore[i];
                let q = 0;
                while q < sf_ngb && ok == 0 fuel SF_GB {
                    if sf_gbv[q] == tok_val[t] && t > sf_gbs[q] && t < sf_gbe[q] {
                        ok = 1;
                    }
                    q = q + 1;
                }
                if ok == 0 && sf_rr[i] == 1 {
                    sf_viol(74, tok_line[t]);
                } else if ok == 0 {
                    sf_gres[g] = 1;
                }
            }
            t = t + 1;
        }
        i = i + 1;
    }
    return 0;
}

// Postorder of a DFS from every function in source order.
fn sf_dfs() -> u64 {
    let r = 0;
    while r < n_fl fuel SF_FN {
        if sf_st[r] == 0 {
            sf_st[r] = 1;
            sf_stk[0] = r;
            sf_ste[0] = sf_ef[r];
            let sp = 1;
            let it = 0;
            while sp > 0 && it < SF_DFS_FUEL fuel SF_DFS_FUEL {
                it = it + 1;
                let x = sf_stk[sp - 1];
                let e = sf_ste[sp - 1];
                if x >= SF_FN {
                    fail_at(1, 0);
                }
                if e < sf_ef[x] + sf_en[x] {
                    sf_ste[sp - 1] = e + 1;
                    if e >= SF_MAXE {
                        fail_at(1, 0);
                    }
                    let y = sf_edge[e];
                    if y >= SF_FN {
                        fail_at(1, 0);
                    }
                    if sf_st[y] == 0 {
                        sf_st[y] = 1;
                        if sp >= SF_FN {
                            fail_at(1, 0);
                        }
                        sf_stk[sp] = y;
                        sf_ste[sp] = sf_ef[y];
                        if sp >= T0_U64_MAX {
                            fail_at(1, 0);
                        }
                        sp = sp + 1;
                    }
                } else {
                    if x >= SF_FN {
                        fail_at(1, 0);
                    }
                    sf_st[x] = 2;
                    if sf_nord == SF_FN {
                        fail_at(1, 0);
                    }
                    sf_ord[sf_nord] = x;
                    sf_nord = sf_nord + 1;
                    sp = sp - 1;
                }
            }
            if sp > 0 {
                fail_at(1, 0);
            }
        }
        r = r + 1;
    }
    return 0;
}

// Mark what the @run functions reach (1), then what only the @run(report)
// functions reach (2).
fn sf_reach() -> u64 {
    sf_reach_m(1);
    sf_reach_m(2);
    return 0;
}

// Mark with m (1 or 2) what the roots of kind m reach that nothing marked
// yet (sf_stk as the queue).
fn sf_reach_m(m: u64) -> u64 {
    let nq = 0;
    let i = 0;
    while i < n_fl fuel SF_FN {
        let fs = sf_fs(i);
        if (sf_attr[fs] & SF_A_RUN) != 0 && (sf_runrep[fs] != 0) == (m == 2) && sf_rr[i] == 0 {
            if m == 1 {
                sf_rr[i] = 1;
            } else {
                sf_rr[i] = 2;
            }
            if nq >= SF_FN {
                fail_at(1, 0);
            }
            sf_stk[nq] = i;
            if nq >= T0_U64_MAX {
                fail_at(1, 0);
            }
            nq = nq + 1;
        }
        i = i + 1;
    }
    let h = 0;
    while h < nq && h < SF_FN fuel SF_FN {
        let x = sf_stk[h];
        h = h + 1;
        if x >= SF_FN {
            fail_at(1, 0);
        }
        let e = sf_ef[x];
        let e_end = sf_eend(x);
        while e < e_end fuel SF_MAXE {
            let y = sf_edge[e];
            if y >= SF_FN {
                fail_at(1, 0);
            }
            if sf_rr[y] == 0 && sf_eon[e] == 0 {
                if m == 1 {
                    sf_rr[y] = 1;
                } else {
                    sf_rr[y] = 2;
                }
                if nq >= SF_FN {
                    fail_at(1, 0);
                }
                sf_stk[nq] = y;
                if nq >= T0_U64_MAX {
                    fail_at(1, 0);
                }
                nq = nq + 1;
            }
            e = e + 1;
        }
    }
    return 0;
}

// ---- the static-allocation meter ----
//
// Nothing on the block path may allocate, map or grow, not even on first
// use: every allocation is made at startup. sf_mal says which functions may
// allocate (a site in their body, guarded or not, or any callee that may);
// a reached function's lazy sites are the allocations @run lets through: a
// guarded region's (an @once region, kind once; a first-use or high-water
// block, kind grow) site or call of a function that may allocate, and a
// mapping sf_alloc_at does not count (MAP_FIXED or unmapped by the same
// function, kind map). tlc check0 lists them (lazy lines) with the report
// reach's direct allocations (runalloc lines); run_alloc_fns counts the
// reached functions with either, and scripts/meter.sh holds its ratchet.
fn sf_alloc_meter() -> u64 {
    let i = 0;
    while i < n_fl && i < SF_FN fuel SF_FN {
        sf_mal[i] = sf_mal0[i];
        i = i + 1;
    }
    let ch = 1;
    let round = 0;
    while ch && round < 256 fuel 256 {
        ch = 0;
        let k = 0;
        while k < sf_nord && k < SF_FN fuel SF_FN {
            let x = sf_ord[k];
            if x >= SF_FN {
                fail_at(1, 0);
            }
            if sf_mal[x] == 0 {
                let e = sf_ef[x];
                let ee = sf_eend(x);
                let hit = 0;
                while e < ee && hit == 0 fuel SF_MAXE {
                    let y = sf_edge[e];
                    if y >= SF_FN {
                        fail_at(1, 0);
                    }
                    if sf_mal[y] != 0 {
                        hit = 1;
                    }
                    e = e + 1;
                }
                if hit {
                    sf_mal[x] = 1;
                    ch = 1;
                }
            }
            k = k + 1;
        }
        round = round + 1;
    }
    sf_warm();
    sf_prefix_warm();
    sf_nlz = 0;
    sf_nlzf = 0;
    sf_nrar = 0;
    sf_nrr2 = 0;
    sf_nwarm = 0;
    i = 0;
    while i < n_fl && i < SF_FN fuel SF_FN {
        if sf_rr[i] != 0 {
            let nl = sf_lazy_fn(i, 0);
            if sf_nlz > T0_U64_MAX - nl {
                fail_at(1, 0);
            }
            sf_nlz = sf_nlz + nl;
            if nl != 0 || sf_dal[i] != 0 {
                sf_nlzf = sf_inc(sf_nlzf);
            }
            if sf_rr[i] == 2 {
                sf_nrr2 = sf_inc(sf_nrr2);
                if sf_dal[i] != 0 {
                    sf_nrar = sf_inc(sf_nrar);
                }
            }
        }
        i = i + 1;
    }
    return 0;
}

// Whether a var of a guarded block around token t is assigned outside its
// guarded blocks in the run-phase reach (sf_gres).
fn sf_gres_at(t: u64) -> u64 {
    let q = 0;
    while q < sf_ngb && q < SF_GB fuel SF_GB {
        if t > sf_gbs[q] && t < sf_gbe[q] {
            let v = sf_gbv[q];
            if v >= SYM_CAP {
                fail_at(1, 0);
            }
            if sf_gres[v] != 0 {
                return 1;
            }
        }
        q = q + 1;
    }
    return 0;
}

// sf_pbad (above, "Warm by main's startup prefix"): per run-phase entry R,
// what may reach R (a walk of the reversed graph, sf_oq as its queue), what
// main's prefix for R surely calls (sf_must_scan, sf_stk as the queue), and
// R's run-phase reach (sf_ste as the queue), marked bad where the prefix
// did not surely call it.
fn sf_prefix_warm() -> u64 {
    let i = 0;
    while i < n_fl && i < SF_FN fuel SF_FN {
        sf_rrv[i] = 0;
        sf_wpre[i] = 0;
        sf_pbad[i] = 0;
        i = i + 1;
    }
    sf_rst = 0;
    sf_wst2 = 0;
    sf_wpe = 0;
    let hasm = sf_fi[S_MAIN] != 0;
    i = 0;
    while i < n_fl && i < SF_FN fuel SF_FN {
        if (sf_attr[sf_fs(i)] & SF_A_RUN) != 0 {
            sf_rst = sf_inc(sf_rst);
            sf_wst2 = sf_inc(sf_wst2);
            if hasm {
                sf_reach_to(i);
                sf_wq = 0;
                sf_wpl = 0;
                sf_must_scan(sf_fn_of(S_MAIN), 1);
                sf_rpe[i] = sf_wpl;
                let h = 0;
                while h < sf_wq && h < SF_FN fuel SF_FN {
                    let g = sf_stk[h];
                    h = h + 1;
                    sf_must_scan(g, 0);
                }
            }
            sf_prefix_mark(i);
        }
        i = i + 1;
    }
    return 0;
}

// Mark with sf_rst every function that may reach function r (r included).
fn sf_reach_to(r: u64) -> u64 {
    if r >= SF_FN {
        fail_at(1, 0);
    }
    let st = sf_rst;
    sf_rrv[r] = st;
    sf_oq[0] = r;
    let nq = 1;
    let h = 0;
    while h < nq && h < SF_FN fuel SF_FN {
        let y = sf_oq[h];
        h = h + 1;
        if y >= SF_FN {
            fail_at(1, 0);
        }
        let b = sf_rf[y];
        let c = sf_rn[y];
        if b > SF_MAXE || c > SF_MAXE - b {
            fail_at(1, 0);
        }
        let ee = b + c;
        let e = b;
        while e < ee && e < SF_MAXE fuel SF_MAXE {
            let x = sf_redge[e];
            if x >= SF_FN {
                fail_at(1, 0);
            }
            if sf_rrv[x] != st {
                sf_rrv[x] = st;
                if nq >= SF_FN {
                    fail_at(1, 0);
                }
                sf_oq[nq] = x;
                nq = nq + 1;
            }
            e = e + 1;
        }
    }
    return 0;
}

// Entry r's run-phase reach (not into guarded regions): sf_pbad where
// main's prefix for r did not surely call the function.
fn sf_prefix_mark(r: u64) -> u64 {
    if r >= SF_FN {
        fail_at(1, 0);
    }
    sf_wst = sf_inc(sf_wst);
    let st = sf_wst;
    sf_wvis[r] = st;
    sf_ste[0] = r;
    let nq = 1;
    let h = 0;
    while h < nq && h < SF_FN fuel SF_FN {
        let y = sf_ste[h];
        h = h + 1;
        if y >= SF_FN {
            fail_at(1, 0);
        }
        if sf_wpre[y] != sf_wst2 {
            sf_pbad[y] = 1;
        }
        let e = sf_ef[y];
        let ee = sf_eend(y);
        while e < ee fuel SF_MAXE {
            let z = sf_edge[e];
            if z >= SF_FN {
                fail_at(1, 0);
            }
            if sf_wvis[z] != st && sf_eon[e] == 0 {
                sf_wvis[z] = st;
                if nq >= SF_FN {
                    fail_at(1, 0);
                }
                sf_ste[nq] = z;
                nq = nq + 1;
            }
            e = e + 1;
        }
    }
    return 0;
}

@capacity(SF_FN, drop) var sf_wq: u64;
// The line of the statement that ends main's startup prefix (+ 1; 0: none).
var sf_wpe: u64;

// Function i's top-level statements: queue the user functions each surely
// calls (sf_must_add), up to the first statement that may leave the
// function (a return, break or continue in it: a return statement's own
// calls count; in main an if or while that may return does not stop it,
// since that path ends the program). An if or while statement's calls are
// not sure; nor are calls after a && or || in a statement. With pre (main's
// prefix, 1 in main itself), also up to the first statement that may reach
// a run-phase entry: when that statement is a plain call f(...); whose
// arguments do not, the scan goes on into f's own statements (pre 2: they
// run before f reaches the run phase), else it stops there (sf_wpe).
fn sf_must_scan(i0: u64, pre0: u64) -> u64 {
    let i = i0;
    let pre = pre0;
    let depth = 0;
    while depth < 64 fuel 64 {
        depth = depth + 1;
        if i >= SF_FN {
            fail_at(1, 0);
        }
        let bs = sf_bs[i];
        let be = sf_be[i];
        if bs == 0 || be >= MAX_TOK - 1 || be <= bs {
            return 0;
        }
        let t = bs + 1;
        // an @once function's guard: when it returns, the region ran before
        // (73), so the region's calls are as sure as a call of the function
        let ors = sf_ors[i];
        let ore = sf_ore[i];
        if sf_once[sf_fs(i)] != 0 && ors > t && ors < ore && ore <= be {
            t = ors;
            be = ore;
        }
        let n = 0;
        let into = SF_NONE;
        while t < be && n < MAX_TOK && into == SF_NONE fuel MAX_TOK {
            n = n + 1;
            let e = sf_stmt_end(t, be);
            if e <= t {
                return 0;
            }
            if pre != 0 && sf_span_reaches_run(t, e) {
                into = sf_plain_call(t, e);
                if into == SF_NONE {
                    let ln = sf_inc(sf_tl(t));
                    sf_wpl = ln;
                    if sf_wpe == 0 || ln < sf_wpe {
                        sf_wpe = ln;
                    }
                    return 0;
                }
                sf_must_args(t, e);
            } else {
                let ex = sf_span_exits(t, e);
                if sf_iskw(t, S_IF) || sf_iskw(t, S_WHILE) {
                    if ex && pre != 1 {
                        return 0;
                    }
                } else if sf_iskw(t, S_RETURN) {
                    sf_must_span(t, e);
                    return 0;
                } else {
                    if ex {
                        return 0;
                    }
                    sf_must_span(t, e);
                }
                t = e;
            }
        }
        if into == SF_NONE {
            return 0;
        }
        i = into;
        pre = 2;
    }
    return 0;
}

// The function the statement [t0, e) calls when it is a plain call
// "f(args);", "return f(args);", "let x = f(args);" or "x = f(args);" whose
// arguments reach no run-phase entry, else SF_NONE.
fn sf_plain_call(t0: u64, e: u64) -> u64 {
    if t0 >= MAX_TOK - 4 || e >= MAX_TOK || e < 2 {
        return SF_NONE;
    }
    let t = t0;
    if sf_iskw(t0, S_RETURN) {
        t = t0 + 1;
    } else if sf_iskw(t0, S_LET) && tok_kind[t0 + 1] == TK_IDENT && sf_isp(t0 + 2, P_EQ) {
        t = t0 + 3;
    } else if tok_kind[t0] == TK_IDENT && sf_isp(t0 + 1, P_EQ) {
        t = t0 + 2;
    }
    if tok_kind[t] != TK_IDENT || !sf_isp(t + 1, P_LP) || !sf_user(tok_val[t]) {
        return SF_NONE;
    }
    let m = sf_match(t + 1);
    if m != e - 2 || !sf_isp(e - 1, P_SEMI) {
        return SF_NONE;
    }
    if sf_span_reaches_run(t + 2, m) {
        return SF_NONE;
    }
    return sf_fn_of(tok_val[t]);
}

// The token after the statement that starts at t (body end be): an if
// (with its else chain) or while through its block's "}", else through its
// ";" at bracket depth 0.
fn sf_stmt_end(t: u64, be: u64) -> u64 {
    if t >= be || be >= MAX_TOK {
        return be;
    }
    if sf_iskw(t, S_IF) || sf_iskw(t, S_WHILE) {
        let j = sf_find_p(t, P_LB);
        if j >= be {
            return be;
        }
        let m = sf_match(j);
        if m >= be {
            return be;
        }
        let k = 0;
        while sf_iskw(m + 1, S_ELSE) && k < MAX_TOK fuel MAX_TOK {
            k = k + 1;
            let j2 = sf_find_p(m + 1, P_LB);
            if j2 >= be {
                return be;
            }
            m = sf_match(j2);
            if m >= be {
                return be;
            }
        }
        return m + 1;
    }
    let d = 0;
    let j = t;
    while j < be fuel MAX_TOK {
        if sf_isp(j, P_LP) || sf_isp(j, P_LS) || sf_isp(j, P_LB) {
            if d < MAX_TOK {
                d = d + 1;
            }
        } else if sf_isp(j, P_RP) || sf_isp(j, P_RS) || sf_isp(j, P_RB) {
            if d > 0 {
                d = d - 1;
            }
        } else if d == 0 && sf_isp(j, P_SEMI) {
            return j + 1;
        }
        j = j + 1;
    }
    return be;
}

// Whether tokens [a, b) hold a return, break or continue.
fn sf_span_exits(a: u64, b: u64) -> u64 {
    let j = a;
    while j < b && j < MAX_TOK fuel MAX_TOK {
        if sf_iskw(j, S_RETURN) || sf_iskw(j, S_BREAK) || sf_iskw(j, S_CONTINUE) {
            return 1;
        }
        j = j + 1;
    }
    return 0;
}

// Whether tokens [a, b) call a function that may reach a run-phase entry,
// or call2.
fn sf_span_reaches_run(a: u64, b: u64) -> u64 {
    let j = a;
    while j < b && j < MAX_TOK - 1 fuel MAX_TOK {
        if tok_kind[j] == TK_IDENT && sf_isp(j + 1, P_LP) {
            let s = tok_val[j];
            if s == S_CALL2 {
                return 1;
            }
            if sf_user(s) && sf_rrv[sf_fn_of(s)] == sf_rst {
                return 1;
            }
        }
        j = j + 1;
    }
    return 0;
}

// The arguments of the plain call statement [t, e) (sf_plain_call): queue
// what they surely call.
fn sf_must_args(t: u64, e: u64) -> u64 {
    let j = sf_find_p(t, P_LP);
    if j >= e || e < 2 {
        return 0;
    }
    return sf_must_span(j + 1, e - 2);
}

// Queue the user functions tokens [a, b) call before any && or ||.
fn sf_must_span(a: u64, b: u64) -> u64 {
    let j = a;
    while j < b && j < MAX_TOK - 1 fuel MAX_TOK {
        if sf_isp(j, P_ANDAND) || sf_isp(j, P_OROR) {
            return 0;
        }
        if tok_kind[j] == TK_IDENT && sf_isp(j + 1, P_LP) && sf_user(tok_val[j]) {
            let y = sf_fn_of(tok_val[j]);
            if sf_wpre[y] != sf_wst2 && sf_wq < SF_FN {
                sf_wpre[y] = sf_wst2;
                sf_stk[sf_wq] = y;
                sf_wq = sf_wq + 1;
            }
        }
        j = j + 1;
    }
    return 0;
}

// sf_wrm and sf_wbad (above, "Warm sites").
fn sf_warm() -> u64 {
    sf_nwt = 0;
    let i = 0;
    while i < n_fl && i < SF_FN fuel SF_FN {
        sf_wrm[i] = 0;
        sf_wbad[i] = 0;
        sf_wvis[i] = 0;
        i = i + 1;
    }
    sf_wst = 0;
    // each root's warming init (an @after(I) with I @init), numbered
    i = 0;
    while i < n_fl && i < SF_FN fuel SF_FN {
        let k = sf_winit(i);
        if k != SF_NONE && k >= sf_nwt && sf_nwt < 8 {
            let w = sf_wtarget(i);
            sf_wt[sf_nwt] = w;
            sf_wbfs(w, sf_nwt, 1);
            sf_nwt = sf_nwt + 1;
        }
        i = i + 1;
    }
    // each root's reach: what it reaches is warm for it only when its init
    // reaches it too
    i = 0;
    while i < n_fl && i < SF_FN fuel SF_FN {
        if (sf_attr[sf_fs(i)] & SF_A_RUN) != 0 {
            sf_wbfs(i, sf_winit(i), 2);
        }
        i = i + 1;
    }
    return 0;
}

// Function i's warming init: the index in sf_wt of its @after target (a
// new index sf_nwt when not listed yet, SF_NONE when the table is full),
// or SF_NONE when it has no @after or the target is not @init.
fn sf_winit(i: u64) -> u64 {
    let w = sf_wtarget(i);
    if w == SF_NONE {
        return SF_NONE;
    }
    let k = 0;
    while k < sf_nwt && k < 8 fuel 8 {
        if sf_wt[k] == w {
            return k;
        }
        k = k + 1;
    }
    if sf_nwt >= 8 {
        return SF_NONE;
    }
    return sf_nwt;
}

// Function i's @after target when it is an @init function (its index), else
// SF_NONE; only for a run-phase root.
fn sf_wtarget(i: u64) -> u64 {
    let fs = sf_fs(i);
    if (sf_attr[fs] & SF_A_RUN) == 0 {
        return SF_NONE;
    }
    let a = af_req[fs];
    if a == 0 || a > SYM_CAP {
        return SF_NONE;
    }
    let s = a - 1;
    if sf_fi[s] == 0 || (sf_attr[s] & SF_A_INIT) == 0 {
        return SF_NONE;
    }
    return sf_fn_of(s);
}

// A walk from function x: mode 1 over every edge, setting bit k of sf_wrm;
// mode 2 over the run-phase edges (not into guarded regions), setting
// sf_wbad where k is SF_NONE or bit k is clear (sf_stk as the queue).
fn sf_wbfs(x: u64, k: u64, mode: u64) -> u64 {
    if x >= SF_FN {
        fail_at(1, 0);
    }
    sf_wst = sf_inc(sf_wst);
    let st = sf_wst;
    let bit = 0;
    if k < 8 {
        bit = 1 << k;
    }
    sf_wvis[x] = st;
    sf_stk[0] = x;
    let nq = 1;
    let h = 0;
    while h < nq && h < SF_FN fuel SF_FN {
        let y = sf_stk[h];
        h = h + 1;
        if y >= SF_FN {
            fail_at(1, 0);
        }
        if mode == 1 {
            sf_wrm[y] = sf_wrm[y] | (bit & 255);
        } else if bit == 0 || (sf_wrm[y] & bit) == 0 {
            sf_wbad[y] = 1;
        }
        let e = sf_ef[y];
        let ee = sf_eend(y);
        while e < ee fuel SF_MAXE {
            let z = sf_edge[e];
            if z >= SF_FN {
                fail_at(1, 0);
            }
            if sf_wvis[z] != st && (mode == 1 || sf_eon[e] == 0) {
                sf_wvis[z] = st;
                if nq >= SF_FN {
                    fail_at(1, 0);
                }
                sf_stk[nq] = z;
                nq = nq + 1;
            }
            e = e + 1;
        }
    }
    return 0;
}

@total fn sf_inc(v: u64) -> u64 {
    if v >= T0_U64_MAX {
        fail_at(1, 0);
    }
    return v + 1;
}

// Function i's lazy sites (above); with pr, one "lazy" line each.
fn sf_lazy_fn(i: u64, pr: u64) -> u64 {
    if i >= SF_FN {
        fail_at(1, 0);
    }
    let t = sf_bs[i];
    let e = sf_be[i];
    if t == 0 || e >= MAX_TOK - 1 {
        return 0;
    }
    let n = 0;
    while t < e fuel MAX_TOK {
        if tok_kind[t] == TK_IDENT && sf_isp(t + 1, P_LP) {
            let s = tok_val[t];
            let inreg = t >= sf_ors[i] && t < sf_ore[i];
            let once = inreg || sf_tgb[t] != 0;
            let k = 0;
            let al = 0;
            if sf_user(s) {
                al = once && sf_mal[sf_fn_of(s)] != 0;
            } else if sf_alloc_any(i, t) {
                al = once;
                if once == 0 && sf_amap != 0 {
                    k = 3;
                }
            }
            if al {
                k = 2;
                if inreg {
                    k = 1;
                } else if sf_tgb[t] == 2 {
                    k = 11;
                }
            }
            if (k == 1 || k == 11) && (sf_wbad[i] == 0 || sf_pbad[i] == 0) && (k == 1 || sf_gres_at(t) == 0) {
                // warm: counted apart, listed as "warm" lines
                if pr == 0 {
                    sf_nwarm = sf_inc(sf_nwarm);
                }
                if pr {
                    sf_zputw(12);
                    sf_put_name(fl_sym[i]);
                    sf_putn(1, sf_tl(t));
                    sf_putw(24);
                }
                k = 0;
            }
            if k != 0 {
                n = sf_inc(n);
                if pr {
                    sf_zputw(1);
                    sf_put_name(fl_sym[i]);
                    sf_putn(1, sf_tl(t));
                    sf_zputw(2);
                    if k == 11 {
                        sf_zputw(11);
                    } else {
                        sf_zputw(k + 2);
                    }
                    sf_putw(24);
                }
            }
        }
        t = t + 1;
    }
    return n;
}

@total fn sf_zputw(w: u64) -> u64 {
    let i = 0;
    let k = 0;
    while k < w && i < 184 fuel 184 {
        if sf_ztxt[i] == 0 {
            k = k + 1;
        }
        i = i + 1;
    }
    while i < 184 && sf_ztxt[i] != 0 fuel 184 {
        put(sf_ztxt[i]);
        i = i + 1;
    }
    return 0;
}

// tlc check0's runalloc and lazy lines.
fn sf_alloc_report() -> u64 {
    let i = 0;
    while i < n_fl && i < SF_FN fuel SF_FN {
        let dal = sf_dal[i];
        if sf_rr[i] == 2 && dal != 0 {
            sf_zputw(0);
            sf_put_name(fl_sym[i]);
            sf_putn(1, dal - 1);
            sf_putw(24);
        }
        if sf_rr[i] != 0 {
            sf_lazy_fn(i, 1);
        }
        let pe = sf_rpe[i];
        if (sf_attr[sf_fs(i)] & SF_A_RUN) != 0 && pe != 0 && (sf_nrr2 != 0 || sf_nlzf != 0 || sf_nwarm != 0) {
            sf_zputw(15);
            sf_put_name(fl_sym[i]);
            sf_putn(1, pe - 1);
            sf_putw(24);
        }
        i = i + 1;
    }
    return 0;
}

// ---- violations and sites ----

@total fn sf_viol(code: u64, line: u64) -> u64 {
    if sf_quiet || sf_infer {
        return 0;
    }
    if sf_rep == 0 {
        fail_at(code, line);
    }
    if sf_nv < SF_VIO {
        sf_vc[sf_nv] = code;
        sf_vl[sf_nv] = line;
    }
    sf_nv = sf_nv + 1;
    return 0;
}

// A trap site, proven unreachable or not.
@total fn sf_site(ok: u64, line: u64) -> u64 {
    if sf_quiet || sf_infer {
        return 0;
    }
    let ic1 = sf_ntr[sf_cur];
    if ic1 >= T0_U64_MAX {
        fail_at(1, 0);
    }
    sf_ntr[sf_cur] = ic1 + 1;
    if ok == 0 {
        let ic1 = sf_nun[sf_cur];
        if ic1 >= T0_U64_MAX {
            fail_at(1, 0);
        }
        sf_nun[sf_cur] = ic1 + 1;
        if sf_ctot {
            sf_viol(65, line);
        }
    }
    return 0;
}

// The + at sf_opt on a real walk: proven (ok), and only by a parameter's
// region requirement (df).
@total fn sf_pv_note(ok: u64, df: u64) -> u64 {
    if sf_quiet || sf_infer {
        return 0;
    }
    let t = sf_opt;
    if t >= MAX_TOK {
        return 0;
    }
    let v = sf_pvs[t];
    if ok == 0 || v == 2 {
        sf_pvs[t] = 2;
    } else if df || v == 3 {
        sf_pvs[t] = 3;
    } else {
        sf_pvs[t] = 1;
    }
    return 0;
}

// A real walk's call to function j proved its @pre there (ok) or not.
@total fn sf_pv_ub(j: u64, ok: u64) -> u64 {
    if sf_quiet || sf_infer || ok || j >= SF_FN {
        return 0;
    }
    sf_pvub[j] = 1;
    return 0;
}

// The same for one of j's region contracts. Where j gives results a
// region, the region sf_cur's walk gave this call's result rests on that
// contract too (sf_pvua).
@total fn sf_pv_ur(j: u64, ok: u64) -> u64 {
    if sf_quiet || sf_infer || ok || j >= SF_FN {
        return 0;
    }
    sf_pvur[j] = 1;
    let c = sf_cur;
    if c < SF_FN && sf_pv_rret(j) {
        sf_pvua[c] = 1;
    }
    return 0;
}

// The same for one of j's @span arguments (also a region contract,
// sf_pv_ur).
@total fn sf_pv_us(j: u64, ok: u64) -> u64 {
    if sf_quiet || sf_infer || ok || j >= SF_FN {
        return 0;
    }
    sf_pvus[j] = 1;
    let t = sf_pvat;
    if t < MAX_TOK {
        sf_pvcs[t] = 2;
    }
    return 0;
}

// A real walk reached the call at token t (after its "(") in sf_cur.
@total fn sf_pv_cvisit(t: u64) -> u64 {
    sf_pvat = MAX_TOK;
    if sf_quiet || sf_infer || t >= MAX_TOK || sf_cur >= SF_FN {
        return 0;
    }
    sf_pvat = t;
    if sf_is_checked(sf_cur) == 0 {
        sf_pvcs[t] = 2;
    } else if sf_pvcs[t] == 0 {
        sf_pvcs[t] = 1;
    }
    return 0;
}

// Whether every real walk that reached the call at token t (after its
// "(") proved its callee's @span arguments there, in a checked caller: a
// copy of the callee inlined there needs no span check, since the lengths
// hold for this call (each proof rests on an interval or on the caller's
// own span length, both of which hold).
@total fn sf_pv_cs(t: u64) -> u64 {
    if t >= MAX_TOK || t == 0 {
        return 0;
    }
    if tok_kind[t - 1] != TK_P || tok_val[t - 1] != P_LP {
        return 0;
    }
    return sf_pvcs[t] == 1;
}

// Whether gen.tl checks function i's @span lengths on entry (t0_span_entry):
// it has a @span, and some real walk's call did not prove one, or a caller
// the checker does not walk (a @legacy file's), an unchecked one or none at
// all may call it (rg_open). A @span(p, n * K) bounds n by 2^47 / K on
// entry (region.tl rg_spans), an interval every product, sum and index
// bound drawn from n rests on, and sf_pv_taint keeps traps only for the
// sums a region fact proved: the check makes the interval hold.
@total fn sf_pv_sck(i: u64) -> u64 {
    if i >= SF_FN {
        fail_at(1, 0);
    }
    if rg_spn[sf_fs(i)] == 0 {
        return 0;
    }
    // A function no call names never runs: _start enters main alone, and
    // every other call is a direct call in the source (region.tl rg_inc
    // counts them all, unchecked callers' too), so nothing reaches it to
    // check (a library function a test calls but the validator does not).
    if rg_inc[i] == 0 && sf_fs(i) != S_MAIN {
        return 0;
    }
    return sf_pvus[i] != 0 || rg_open[i] != 0;
}

// A real walk of sf_cur used a span global's span.
@total fn sf_pv_gs(g: u64) -> u64 {
    if sf_quiet || sf_infer || sf_cur >= SF_FN {
        return 0;
    }
    sf_pvgs[sf_cur] = 1;
    let n = sf_npgu;
    if n > 0 && n <= SF_PGN {
        if sf_pgu_f[n - 1] == sf_cur && sf_pgu_g[n - 1] == g {
            return 0;
        }
    }
    if n >= SF_PGN {
        sf_pgov = 1;
        return 0;
    }
    sf_pgu_f[n] = sf_cur;
    sf_pgu_g[n] = g;
    sf_npgu = n + 1;
    return 0;
}

// An assignment of span global g that may store an unsound region (rule 5
// per global, sf_pv_taint): function f, kind k, j (F's index or h's symbol).
@total fn sf_pa_add(f: u64, g: u64, k: u64, j: u64) -> u64 {
    let n = sf_npa;
    if n >= SF_PAN {
        sf_pgov = 1;
        return 0;
    }
    sf_pa_f[n] = f;
    sf_pa_g[n] = g;
    sf_pa_k[n] = k;
    sf_pa_j[n] = j;
    sf_npa = n + 1;
    return 0;
}

// Whether gen.tl checks function i's @pre on entry: some call did not
// prove it.
@total fn sf_pv_ck(i: u64) -> u64 {
    if i >= SF_FN {
        fail_at(1, 0);
    }
    return (sf_attr[sf_fs(i)] & SF_A_PRE) != 0 && sf_pvub[i] != 0;
}

// Function i has a region contract on its parameters, one its callers
// prove: a @span of a parameter, or a requirement on one (bytes mapped,
// room for an addend), or sites proved by one (rg_nd). A @span(return,
// ...) alone is not one: i proves it, and assumes nothing of its callers.
@total fn sf_pv_rgc(i: u64) -> u64 {
    if i >= SF_FN {
        fail_at(1, 0);
    }
    if rg_nd[i] != 0 {
        return 1;
    }
    let k = 0;
    while k < RG_PMAX fuel RG_PMAX {
        let x = i * RG_PMAX + k;
        if x >= 524288 {
            fail_at(1, 0);
        }
        if rg_req[x] != 0 || rg_ovf[x] != 0 {
            return 1;
        }
        k = k + 1;
    }
    // A @span0 (each call proves 0 or the bytes, rg_span0_call).
    if rg_sp0[sf_fs(i)] != 0 {
        return 1;
    }
    // Its @span's pairs, as rg_span_call walks them.
    let t = rg_spn[sf_fs(i)];
    if t == 0 {
        return 0;
    }
    let e = sf_match(t - 1);
    let g = 0;
    while g < MAX_TOK && t < MAX_TOK && t + 2 < e fuel MAX_TOK {
        g = g + 1;
        if sf_iskw(t, S_RETURN) == 0 {
            return 1;
        }
        rg_slen(i, t + 2);
        let st = 4;
        if rg_sw == 3 {
            st = 6;
        }
        t = t + st;
    }
    return 0;
}

// Function i gives its callers' results a region: a summary of its
// returns, or a @span(return, ...).
@total fn sf_pv_rret(i: u64) -> u64 {
    if i >= SF_FN {
        fail_at(1, 0);
    }
    if rg_ret[i] != 0 {
        return 1;
    }
    let t = rg_spn[sf_fs(i)];
    if t == 0 {
        return 0;
    }
    let e = sf_match(t - 1);
    while t < e && t < MAX_TOK fuel MAX_TOK {
        if sf_iskw(t, S_RETURN) {
            return 1;
        }
        t = t + 1;
    }
    return 0;
}

// ---- accessor guards ----
// A function whose body starts with "if A > B || B - A < K { .. }" or
// "if A > B || K > B - A { .. }" (A and B two of its parameters, K a
// number, a const or a third parameter, no else) runs that block unless
// A + K <= B. At a call where this walk's facts prove A + K <= B, the
// guard is false: sf_pv_note at the call's name token, and gen.tl il_call
// compiles that call's inlined body without the if (t0_gd_skip). The
// facts: the arguments' intervals (A at most B - K), or, for A the local L
// or L + C and B the local N, a relation L + C + K <= N: one an earlier
// guard's call left (sf_rlg), or any other, which may rest on a region
// fact (sf_pvrg, which sf_pv_final drops where those are not backed).
// When the block leaves (its first statement is, or returns, a call that
// never returns: capck.tl cy_dies_at), a call that returned proves
// L + C + K <= N, the relation (sf_rel_d) a later call on the same L and
// N uses until either is assigned (relations name versions) or the walk
// leaves the block, branch or && / || operand that made it.
const SF_GD_KMAX = 4294967296;
var sf_gda: u64;
var sf_gdb: u64;
var sf_gdk: u64;
var sf_gdz: u64;
var sf_gdx: u64;
var sf_gdkp: u64;

// A number or a const's value at token t in sf_gdv; 1 when it is one.
var sf_gdv: u64;
@total fn sf_gd_num(t: u64) -> u64 {
    if t >= MAX_TOK {
        fail_at(1, 0);
    }
    if tok_kind[t] == TK_NUM {
        sf_gdv = tok_val[t];
        return 1;
    }
    let s = tok_val[t];
    if tok_kind[t] == TK_IDENT && s < SYM_CAP && cn_def[s] {
        sf_gdv = cn_val[s];
        return 1;
    }
    return 0;
}

// Whether function j's body starts with such a guard: then sf_gda / sf_gdb
// are A's and B's parameter indexes, sf_gdk is K, sf_gdz the token after
// the guard's "}" and sf_gdx 1 when its block leaves.
fn sf_gd_fn(j: u64) -> u64 {
    if j >= n_fl || j >= SF_FN {
        return 0;
    }
    let b = sf_bs[j];
    if b >= MAX_TOK - 16 || !sf_isp(b, P_LB) {
        return 0;
    }
    if !sf_iskw(b + 1, S_IF) || sf_tk(b + 2) != TK_IDENT || !sf_isp(b + 3, P_GT) || sf_tk(b + 4) != TK_IDENT || !sf_isp(b + 5, P_OROR) {
        return 0;
    }
    if !sf_isp(b + 11, P_LB) {
        return 0;
    }
    let a = sf_ts(b + 2);
    let n = sf_ts(b + 4);
    // "B - A < K" (kt K's token), or "K > B - A"
    let kt = b + 10;
    if sf_tk(b + 6) == TK_IDENT && sf_ts(b + 6) == n && sf_isp(b + 7, P_MINUS) && sf_tk(b + 8) == TK_IDENT && sf_ts(b + 8) == a && sf_isp(b + 9, P_LT) {
        kt = b + 10;
    } else if sf_isp(b + 7, P_GT) && sf_tk(b + 8) == TK_IDENT && sf_ts(b + 8) == n && sf_isp(b + 9, P_MINUS) && sf_tk(b + 10) == TK_IDENT && sf_ts(b + 10) == a {
        kt = b + 6;
    } else {
        return 0;
    }
    if a == n {
        return 0;
    }
    let ia = sf_pidx(j, a);
    let ib = sf_pidx(j, n);
    if ia == SF_NONE || ib == SF_NONE {
        return 0;
    }
    // K a number or const, or a third parameter (sf_gdkp its index + 1)
    let k = 0;
    sf_gdkp = 0;
    if sf_gd_num(kt) {
        if sf_gdv > SF_GD_KMAX {
            return 0;
        }
        k = sf_gdv;
    } else if sf_tk(kt) == TK_IDENT && sf_ts(kt) != a && sf_ts(kt) != n {
        let ik = sf_pidx(j, sf_ts(kt));
        if ik == SF_NONE || ik >= SF_ARGS {
            return 0;
        }
        sf_gdkp = ik + 1;
    } else {
        return 0;
    }
    let e = sf_match(b + 11);
    if e <= b + 11 || e >= MAX_TOK - 2 || e > sf_be[j] || sf_iskw(e + 1, S_ELSE) {
        return 0;
    }
    sf_gda = ia;
    sf_gdb = ib;
    sf_gdk = k;
    sf_gdz = e + 1;
    let s = b + 12;
    if sf_iskw(s, S_RETURN) {
        s = s + 1;
    }
    sf_gdx = cy_dies_at(s);
    return 1;
}

// The largest d with a + d <= b an accessor guard's call left, plus one
// (0: none).
@total fn sf_gd_rel(a: u64, b: u64) -> u64 {
    let best = 0;
    let i = 0;
    while i < sf_nrl fuel SF_REL {
        if sf_rla[i] == a && sf_rlb[i] == b && sf_rlg[i] != 0 {
            if a >= SYM_CAP || b >= SYM_CAP {
                fail_at(1, 0);
            }
            let r1 = sf_rls[i];
            if r1 >= T0_U64_MAX {
                fail_at(1, 0);
            }
            if sf_rlva[i] == sf_ver[a] && sf_rlvb[i] == sf_ver[b] && r1 + 1 > best {
                best = r1 + 1;
            }
        }
        i = i + 1;
    }
    return best;
}

// The call of function j whose name is at token nt and whose na arguments
// are at base (sf_asl / sf_ash / rg_at): its guard's proof and, once it
// returns, the relation it leaves.
fn sf_gd_call(j: u64, base: u64, na: u64, nt: u64) -> u64 {
    if nt >= MAX_TOK || sf_gd_fn(j) == 0 || sf_gda >= na || sf_gdb >= na || sf_gdkp > na {
        return 0;
    }
    let ia = sf_gda;
    let ib = sf_gdb;
    let k = sf_gdk;
    if base >= SF_ARGS || ia >= SF_ARGS || ib >= SF_ARGS || k > SF_GD_KMAX {
        fail_at(1, 0);
    }
    let xa = base + ia;
    let xb = base + ib;
    if xa >= SF_ARGS || xb >= SF_ARGS {
        fail_at(1, 0);
    }
    // K a parameter: its argument's largest value proves, its smallest
    // is the relation a returned call leaves (kr)
    let kr = k;
    let kp = sf_gdkp;
    if kp != 0 {
        if kp > SF_ARGS {
            fail_at(1, 0);
        }
        let xk = base + kp - 1;
        if xk >= SF_ARGS {
            fail_at(1, 0);
        }
        let kh = sf_ash[xk];
        if kh > SF_GD_KMAX {
            return 0;
        }
        k = kh;
        kr = sf_asl[xk];
        if kr > kh {
            kr = kh;
        }
    }
    let blo = sf_asl[xb];
    let ok = blo >= k && sf_ash[xa] <= blo - k;
    let byrel = 0;
    // A as L or L + C, B as N: plain locals (sf_loc 1)
    let l = SF_NONE;
    let c = 0;
    let nb = SF_NONE;
    let ta = rg_at[xa];
    let tb = rg_at[xb];
    if ta >= MAX_TOK - 4 || tb >= MAX_TOK - 2 {
        fail_at(1, 0);
    }
    if sf_tk(tb) == TK_IDENT && (sf_isp(tb + 1, P_COMMA) || sf_isp(tb + 1, P_RP)) && sf_loc[sf_ts(tb)] == 1 {
        nb = sf_ts(tb);
    }
    if sf_tk(ta) == TK_IDENT && sf_loc[sf_ts(ta)] == 1 {
        if sf_isp(ta + 1, P_COMMA) || sf_isp(ta + 1, P_RP) {
            l = sf_ts(ta);
        } else if sf_isp(ta + 1, P_PLUS) && (sf_isp(ta + 3, P_COMMA) || sf_isp(ta + 3, P_RP)) && sf_gd_num(ta + 2) {
            l = sf_ts(ta);
            c = sf_gdv;
        }
    }
    if c > SF_GD_KMAX {
        return 0;
    }
    let rl = l != SF_NONE && nb != SF_NONE && l != nb;
    if ok == 0 && rl && sf_gd_rel(l, nb) > c + k {
        // an earlier guard's call on the same L and N
        ok = 1;
    } else if ok == 0 && rl && sf_rel_max(l, nb) > c + k {
        ok = 1;
        byrel = 1;
    }
    if sf_quiet == 0 && sf_infer == 0 {
        sf_opt = nt;
        sf_pv_note(ok, 0);
        if byrel {
            // a relation may come from a region fact (region.tl's span
            // facts): sf_pv_final drops it where those are not backed
            sf_pvrg[nt] = 1;
        }
    }
    if sf_gdx && rl {
        let m = sf_nrl;
        sf_rel_d(l, nb, c + kr);
        if sf_nrl == m + 1 {
            sf_rlg[m] = 1;
        }
    }
    return 0;
}

// The span global assignments (rg_gspans: "g = F(...);" with F's
// @span(return, ...), "g = 0;", "g = h;" or an mmap or arena_alloc of
// constants): per function, whether its body assigns a span global a user
// function's result (sf_pvga), and per function, whether its result is so
// assigned (sf_pvgf). The other forms rest on no function's facts.
fn sf_pv_gsa() -> u64 {
    let i = 0;
    while i < n_fl fuel SF_FN {
        let t = sf_bs[i];
        let e = sf_be[i];
        while t <= e && t < MAX_TOK fuel MAX_TOK {
            if t > 0 && t + 3 < MAX_TOK && sf_tk(t) == TK_IDENT && sf_isp(t + 1, P_EQ) && !sf_isp(t - 1, P_DOT) && !sf_iskw(t - 1, S_LET) && sf_tk(t + 2) == TK_IDENT && sf_isp(t + 3, P_LP) {
                let s = sf_ts(t);
                let f = sf_ts(t + 2);
                if s >= SYM_CAP || f >= SYM_CAP {
                    fail_at(1, 0);
                }
                if rg_gsp[s] != 0 && sf_fi[f] != 0 {
                    sf_pvga[i] = 1;
                    let j = sf_fn_of(f);
                    sf_pvgf[j] = 1;
                    sf_pa_add(i, s, 1, j);
                }
            }
            if t > 0 && t + 3 < MAX_TOK && sf_tk(t) == TK_IDENT && sf_isp(t + 1, P_EQ) && !sf_isp(t - 1, P_DOT) && !sf_iskw(t - 1, S_LET) && sf_tk(t + 2) == TK_IDENT && sf_isp(t + 3, P_SEMI) {
                let s = sf_ts(t);
                let h = sf_ts(t + 2);
                if s >= SYM_CAP || h >= SYM_CAP {
                    fail_at(1, 0);
                }
                if rg_gsp[s] != 0 && rg_gsp[h] != 0 {
                    sf_pa_add(i, s, 3, h);
                }
            }
            t = t + 1;
        }
        i = i + 1;
    }
    return 0;
}

// The functions whose region facts may rest on a contract nothing backs
// (sf_pvtr). Every call is direct (tl0 has no function values), so a
// fact a walk assumed holds when every call proved it. A @pre some call
// did not prove is checked on entry (sf_pv_ck), so it holds wherever a
// walk assumed it, and so does every interval, relation and summary
// derived from it. A region contract cannot be checked so. Two marks, to
// a fixed point: sf_pvtr, some call of the function may break its region
// facts (code generation keeps their traps), and sf_pvta (within
// sf_pvtr), every call may, because they rest on something besides the
// function's own parameter contracts. A function not in sf_pvta has
// sound region facts on every call that proved its parameter contracts
// by sound facts; one not in sf_pvtr has them on every call.
//  1. A function some call of which did not prove one of its region
//     contracts is in sf_pvtr (sf_pvur).
//  2. A function whose own call of a function that gives results a
//     region did not prove that callee's contract is in sf_pvta
//     (sf_pvua): the result's region rests on nothing, whoever calls.
//  3. A callee of a function in sf_pvtr with a contract on its
//     parameters (sf_pv_rgc) is in sf_pvtr: the caller's region facts
//     proved it there. A callee whose only region contract is its
//     @span(return, ...) assumes nothing its callers prove.
//  4. A caller of a function in sf_pvta that gives results a region is in
//     sf_pvta. A callee only in sf_pvtr gives a sound region to a caller
//     that proved its contracts (else rule 2) by sound facts (else the
//     caller is in sf_pvtr, and that call's region rests on the caller's
//     own facts, which its own marks cover).
//  5. Span globals (rg_gspans) hold a sound region unless some assignment
//     "g = F(...)" stored an unsound one: its function in sf_pvtr (its
//     proof of F's contracts, or a call of F that proved none, rule 2), or
//     F in sf_pvta. Once one may have, every function that used a span
//     global's span is in sf_pvta.
fn sf_pv_taint() -> u64 {
    sf_pv_gsa();
    let i = 0;
    while i < n_fl fuel SF_FN {
        sf_pvtr[i] = sf_pvur[i];
        sf_pvta[i] = sf_pvua[i];
        if sf_pvua[i] {
            sf_pvtr[i] = 1;
        }
        i = i + 1;
    }
    let gs = 0;
    let ch = 1;
    let r = 0;
    while ch && r < SF_PV_ROUNDS fuel SF_PV_ROUNDS {
        ch = 0;
        if sf_pgov == 0 && sf_npa <= SF_PAN && sf_npgu <= SF_PGN {
            // rule 5 per span global
            let a = 0;
            while a < sf_npa fuel SF_PAN {
                let f = sf_pa_f[a];
                let g = sf_pa_g[a];
                let k = sf_pa_k[a];
                let j = sf_pa_j[a];
                let un = 0;
                if k == 1 && f < SF_FN && j < SF_FN {
                    un = sf_pvtr[f] != 0 || sf_pvta[j] != 0;
                } else if k == 2 && f < SF_FN {
                    un = sf_pvtr[f] != 0;
                } else if k == 3 && j < SYM_CAP {
                    un = sf_gun[j] != 0;
                }
                if un && g < SYM_CAP && sf_gun[g] == 0 {
                    sf_gun[g] = 1;
                    ch = 1;
                }
                a = a + 1;
            }
            let u = 0;
            while u < sf_npgu fuel SF_PGN {
                let f = sf_pgu_f[u];
                let g = sf_pgu_g[u];
                if f < SF_FN && g < SYM_CAP && sf_gun[g] != 0 && sf_pvta[f] == 0 {
                    sf_pvta[f] = 1;
                    sf_pvtr[f] = 1;
                    ch = 1;
                }
                u = u + 1;
            }
        }
        i = 0;
        while i < n_fl fuel SF_FN {
            if gs == 0 && sf_pgov != 0 && ((sf_pvga[i] && sf_pvtr[i]) || (sf_pvgf[i] && sf_pvta[i])) {
                gs = 1;
                ch = 1;
            }
            if sf_pvta[i] == 0 && gs && sf_pvgs[i] {
                sf_pvta[i] = 1;
                sf_pvtr[i] = 1;
                ch = 1;
            }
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
                if sf_pvtr[i] && sf_pvtr[j] == 0 && sf_pv_rgc(j) {
                    sf_pvtr[j] = 1;
                    ch = 1;
                }
                if sf_pvta[j] && sf_pvta[i] == 0 && sf_pv_rret(j) {
                    sf_pvta[i] = 1;
                    sf_pvtr[i] = 1;
                    ch = 1;
                }
                k = k + 1;
            }
            i = i + 1;
        }
        r = r + 1;
    }
    // A call from a function in sf_pvtr that proved its callee's @pre only
    // through a relation (sf_pvpr), or a @span length only by a region
    // fact (sf_pvsl), rests on facts that may not hold on that call: the
    // callee checks that contract on entry (sf_pv_ck, sf_pv_sck), and no
    // copy inlined at the call skips it (sf_pv_cs). Intervals and the
    // lengths an interval bounds hold in any case (entry checks back every
    // @pre and span length some call leaves unproven, by induction over
    // the call graph).
    i = 0;
    while i < n_fl fuel SF_FN {
        if sf_pvtr[i] {
            let t1 = sf_bs[i];
            let b1 = sf_be[i];
            while t1 <= b1 && t1 < MAX_TOK fuel MAX_TOK {
                if (sf_pvpr[t1] != 0 || sf_pvsl[t1] != 0) && t1 >= 2 && sf_tk(t1 - 2) == TK_IDENT && sf_isp(t1 - 1, P_LP) {
                    let y1 = sf_ts(t1 - 2);
                    if y1 >= SYM_CAP {
                        fail_at(1, 0);
                    }
                    if sf_fi[y1] != 0 {
                        let j1 = sf_fn_of(y1);
                        if j1 >= SF_FN {
                            fail_at(1, 0);
                        }
                        if sf_pvpr[t1] != 0 {
                            sf_pvub[j1] = 1;
                        }
                        if sf_pvsl[t1] != 0 {
                            sf_pvus[j1] = 1;
                        }
                        sf_pvcs[t1] = 2;
                    }
                }
                t1 = t1 + 1;
            }
        }
        i = i + 1;
    }
    sf_npvr = 0;
    sf_npvc = 0;
    i = 0;
    while i < n_fl fuel SF_FN {
        if sf_pvtr[i] {
            let c_sf_npvr = sf_npvr;
            if c_sf_npvr >= T0_U64_MAX {
                fail_at(1, 0);
            }
            sf_npvr = c_sf_npvr + 1;
        }
        if sf_pv_ck(i) {
            let c_sf_npvc = sf_npvc;
            if c_sf_npvc >= T0_U64_MAX {
                fail_at(1, 0);
            }
            sf_npvc = c_sf_npvc + 1;
        }
        i = i + 1;
    }
    return 0;
}

// After sf_check, before gen_program: the sums whose proof holds whoever
// calls (sf_pvs 4): proven on every real walk (by intervals, relations or
// regions, 1, or by a requirement on a parameter, 3), except, in a
// function whose region facts sf_pv_taint marks, those a region fact
// proved.
fn sf_pv_final() -> u64 {
    sf_pv_taint();
    let i = 0;
    while i < n_fl fuel SF_FN {
        let kr = sf_pvtr[i];
        let t = sf_bs[i];
        let e = sf_be[i];
        while t <= e && t < MAX_TOK fuel MAX_TOK {
            let v = sf_pvs[t];
            let rr = v == 3 || sf_pvrg[t] != 0;
            if (v == 1 || v == 3) && (kr == 0 || rr == 0) {
                sf_pvs[t] = 4;
                let c_sf_npvd = sf_npvd;
                if c_sf_npvd >= T0_U64_MAX {
                    fail_at(1, 0);
                }
                sf_npvd = c_sf_npvd + 1;
            }
            t = t + 1;
        }
        i = i + 1;
    }
    return 0;
}

// tlc build0 sums: per function with a +, "sum NAME proven P trap T" (P
// compiled without their carry check, T with it), then the totals, the
// functions whose region facts sf_pv_taint marked and those whose @pre
// is checked on entry, then "loops proven P counter K": the while loops
// compiled without their fuel counter (the checker proved the fuel lasts)
// and with it, then (when there are any) "guards proven P kept K": the
// calls whose inlined accessor guard the checker proved false
// (sf_gd_call) and those it did not.
var sf_pvtxt: [u8; 80] = "sum \0 proven \0 trap \0sums\0 region \0 entry \0loops\0 counter \0guards\0 kept \0";

@total fn sf_pvw(w: u64) -> u64 {
    let i = 0;
    let k = 0;
    while k < w && i < 80 fuel 80 {
        if sf_pvtxt[i] == 0 {
            k = k + 1;
        }
        i = i + 1;
    }
    while i < 80 && sf_pvtxt[i] != 0 fuel 80 {
        put(sf_pvtxt[i]);
        i = i + 1;
    }
    return 0;
}

fn sf_pv_report() -> u64 {
    let ap = 0;
    let at = 0;
    let lp = 0;
    let lk = 0;
    let gp = 0;
    let gk = 0;
    let i = 0;
    while i < n_fl fuel SF_FN {
        let np = 0;
        let nt = 0;
        let t = sf_bs[i];
        let e = sf_be[i];
        while t <= e && t < MAX_TOK fuel MAX_TOK {
            let v = sf_pvs[t];
            if tok_kind[t] == TK_IDENT && tok_val[t] == S_FUEL {
                if v == 4 {
                    lp = sf_add64(lp, 1);
                } else {
                    lk = sf_add64(lk, 1);
                }
            } else if tok_kind[t] == TK_IDENT && t + 1 < MAX_TOK && tok_kind[t + 1] == TK_P && tok_val[t + 1] == P_LP {
                // a call's name: its accessor guard (sf_gd_call)
                if v == 4 {
                    gp = sf_add64(gp, 1);
                } else if v != 0 {
                    gk = sf_add64(gk, 1);
                }
            } else if v == 4 {
                let c_np = np;
                if c_np >= T0_U64_MAX {
                    fail_at(1, 0);
                }
                np = c_np + 1;
            } else if v != 0 || (tok_kind[t] == TK_P && tok_val[t] == P_PLUS) {
                let c_nt = nt;
                if c_nt >= T0_U64_MAX {
                    fail_at(1, 0);
                }
                nt = c_nt + 1;
            }
            t = t + 1;
        }
        if np != 0 || nt != 0 {
            sf_pvw(0);
            sf_put_name(sf_fs(i));
            sf_pvw(1);
            put_num(np);
            sf_pvw(2);
            put_num(nt);
            put(10);
        }
        if ap > T0_U64_MAX - np {
            fail_at(1, 0);
        }
        ap = ap + np;
        if at > T0_U64_MAX - nt {
            fail_at(1, 0);
        }
        at = at + nt;
        i = i + 1;
    }
    sf_pvw(3);
    sf_pvw(1);
    put_num(ap);
    sf_pvw(2);
    put_num(at);
    sf_pvw(4);
    put_num(sf_npvr);
    sf_pvw(5);
    put_num(sf_npvc);
    put(10);
    sf_pvw(6);
    sf_pvw(1);
    put_num(lp);
    sf_pvw(7);
    put_num(lk);
    put(10);
    if gp != 0 || gk != 0 {
        sf_pvw(8);
        sf_pvw(1);
        put_num(gp);
        sf_pvw(9);
        put_num(gk);
        put(10);
    }
    return 0;
}

// A trap site of kind k (1 + 2 - 3 * 4 / 5 % 6 << 7 >> 8 index 9 shift
// count 10 carry 11 store8 / store32 value 12 syscall 13 u8 store 14 fuel
// 15 raw): unproven
// ones are listed by tlc check0 as "site L kind K".
fn sf_sitek(ok: u64, line: u64, k: u64) -> u64 {
    if ok == 0 && sf_rep && sf_quiet == 0 && sf_infer == 0 && sf_nus < SF_US {
        sf_usk[sf_nus] = k;
        sf_usl[sf_nus] = line;
        sf_nus = sf_nus + 1;
    }
    return sf_site(ok, line);
}

// Halt sites (docs/ARCHITECTURE.md, "Halts are counted sites"): a call to
// exit or to a function that never returns (tl0c/capck.tl cy_die) stops
// the process. That is no trap, but it is no proof either: a checked
// function's halt is counted per function (check0 "halts N") and listed
// ("halt L").
const SF_HS = 65536;
var sf_nhalt: [u64; SF_FN];
var sf_hsl: [u64; SF_HS];
@capacity(SF_HS, drop) var sf_nhs: u64;

// Whether the call of symbol n halts: exit, or a function that never returns.
@total fn sf_halts_sym(n: u64) -> u64 {
    if n >= SYM_CAP {
        fail_at(1, 0);
    }
    if n == S_EXIT {
        return 1;
    }
    let fi = sf_fi[n];
    if fi == 0 || fi > SF_FN {
        return 0;
    }
    return cy_die[fi - 1] != 0;
}

// Whether function i's file carries the module attribute @halts("reason");.
@total fn sf_halt_file(i: u64) -> u64 {
    if i >= SF_FN {
        fail_at(1, 0);
    }
    let f = sf_file_of(fl_tok[i]);
    if f >= MAX_FILES1 {
        fail_at(1, 0);
    }
    return sf_fileh[f] != 0;
}

// Every function that never returns (tl0c/capck.tl cy_die) is a halt
// primitive and says so in its type, "fn f(..) -> !" (tl0c/lex.tl, 183
// checks it): 225 at its name otherwise, outside @legacy; files. So the
// halt primitives are the declared ones, which scripts/meter.sh counts
// calls to.
@total fn sf_halt_decls() -> u64 {
    let i = 0;
    while i < n_fl && i < SF_FN fuel SF_FN {
        if cy_die[i] != 0 && cy_bang[i] == 0 {
            let f = sf_file_of(fl_tok[i]);
            if f >= MAX_FILES1 {
                fail_at(1, 0);
            }
            if (sf_fmode[f] & SF_M_LEGACY) == 0 {
                sf_viol(225, sf_tl(fl_tok[i]));
            }
        }
        i = i + 1;
    }
    return 0;
}

// The call of symbol n, its first argument at token at, at line: count it
// when it halts (exit, syscall6(60 or 231, ...), or a function that never
// returns).
@total fn sf_halt_at(n: u64, at: u64, line: u64) -> u64 {
    if sf_quiet || sf_infer || sf_cur >= SF_FN {
        return 0;
    }
    if sf_halts_sym(n) == 0 && !(n == S_SYSCALL6 && at >= 2 && cy_dies_at(at - 2)) {
        return 0;
    }
    let c = sf_nhalt[sf_cur];
    if c >= T0_U64_MAX {
        fail_at(1, 0);
    }
    sf_nhalt[sf_cur] = c + 1;
    // @total (or @consensus) written on a function means it cannot stop
    // the process: a halt there is 224 unless the function or its file
    // says why it may (@halts("reason")).
    let fs = fl_sym[sf_cur];
    if fs >= SYM_CAP {
        fail_at(1, 0);
    }
    if sf_dflt[sf_cur] == 0 && (sf_attr[fs] & SF_A_TOTAL) != 0 && sf_fnh[fs] == 0 && sf_halt_file(sf_cur) == 0 {
        sf_viol(224, line);
    }
    if sf_rep && sf_nhs < SF_HS {
        sf_hsl[sf_nhs] = line;
        sf_nhs = sf_nhs + 1;
    }
    return 0;
}

@total fn sf_raw(line: u64) -> u64 {
    if sf_quiet || sf_infer {
        return 0;
    }
    let ic1 = sf_nraw[sf_cur];
    if ic1 >= T0_U64_MAX {
        fail_at(1, 0);
    }
    sf_nraw[sf_cur] = ic1 + 1;
    if sf_rep && sf_nus < SF_US {
        sf_usk[sf_nus] = 15;
        sf_usl[sf_nus] = line;
        sf_nus = sf_nus + 1;
    }
    if sf_ctot {
        sf_viol(65, line);
    }
    return 0;
}

// ---- facts ----

fn sf_set(s: u64, l: u64, lo: u64, hi: u64) -> u64 {
    if sf_nlg == SF_LOG {
        t0_lim(17);
    }
    sf_lgs[sf_nlg] = s;
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    sf_lgl[sf_nlg] = sf_loc[s];
    sf_lgv[sf_nlg] = sf_ver[s];
    sf_lglo[sf_nlg] = sf_vlo[s];
    sf_lghi[sf_nlg] = sf_vhi[s];
    sf_nlg = sf_nlg + 1;
    sf_loc[s] = l;
    sf_vlo[s] = lo;
    sf_vhi[s] = hi;
    return 0;
}

// After sf_undo(m) from log top nl: the entries m..nl were a block's (an
// if's then block, a loop body), and the path that starts now (the else
// path, the way out of the loop) holds the values from before it. In a
// walk with @ensures clauses (tl0c/ensures.tl) each symbol whose version
// the block moved gets a fresh one, so no fact keyed to a version of the
// block (a store's exact change, a copy, an open when-clause) reaches the
// path; in every walk a when-clause open on a local the block moved is
// closed (es_pmoved), since a caller's facts take its C whether or not
// the caller has clauses of its own.
@total fn sf_rebase(m: u64, nl: u64) -> u64 {
    // In every walk: no when-clause open on what the block moved survives.
    es_pmoved(m, nl);
    if es_cur == 0 {
        return 0;
    }
    let k = m;
    while k < nl && k < SF_LOG fuel SF_LOG {
        let s = sf_lgs[k];
        if s >= SYM_CAP {
            fail_at(1, 0);
        }
        let v = sf_ver[s];
        if v != sf_lgv[k] {
            if v >= T0_U64_MAX - 1 {
                fail_at(1, 0);
            }
            sf_ver[s] = v + 1;
        }
        k = k + 1;
    }
    return 0;
}

@total fn sf_undo(m: u64) -> u64 {
    let k = 0;
    while k < SF_LOG && sf_nlg > m fuel SF_LOG {
        k = k + 1;
        sf_nlg = sf_nlg - 1;
        let s = sf_lgs[sf_nlg];
        if s >= SYM_CAP {
            fail_at(1, 0);
        }
        sf_loc[s] = sf_lgl[sf_nlg];
        sf_vlo[s] = sf_lglo[sf_nlg];
        sf_vhi[s] = sf_lghi[sf_nlg];
    }
    return 0;
}

// Local s gets a new value in [lo, hi] (a local that shadows a @capacity
// counter, sf_loc 4, stays one).
@total fn sf_assign(s: u64, lo: u64, hi: u64) -> u64 {
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    let l = 1;
    if sf_loc[s] == 4 {
        l = 4;
    }
    sf_set(s, l, lo, hi);
    let ic1 = sf_ver[s];
    if ic1 >= T0_U64_MAX {
        fail_at(1, 0);
    }
    sf_ver[s] = ic1 + 1;
    return 0;
}

// A new local s (a let or a parameter) in [lo, hi]. One named like a
// @capacity counter shadows it (sf_loc 4): the counter's [0, N] facts, its
// store checks and its resets after calls are the global's, not this
// local's.
@total fn sf_bind(s: u64, lo: u64, hi: u64) -> u64 {
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    sf_assign(s, lo, hi);
    if cy_n[s] != 0 {
        sf_loc[s] = 4;
    }
    return 0;
}

// After a capacity reset (cy_reset, cy_after) from log mark m: the locals
// that shadow a counter keep their own facts.
@total fn sf_cy_keep(m: u64) -> u64 {
    let k = m;
    while k < sf_nlg fuel SF_LOG {
        if sf_lgl[k] == 4 {
            let s = sf_lgs[k];
            if s >= SYM_CAP {
                fail_at(1, 0);
            }
            sf_loc[s] = 4;
            sf_vlo[s] = sf_lglo[k];
            sf_vhi[s] = sf_lghi[k];
        }
        k = k + 1;
    }
    return 0;
}

// Whether s is a scalar global.
@total fn sf_gscalar(s: u64) -> u64 {
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    if gv_def[s] == 0 {
        return 0;
    }
    let k = ty_kind[gv_ty[s]];
    return k == TYK_U64 || k == TYK_U8;
}

// Scalar global g's range: [0, hi].
@total fn sf_ghi(g: u64) -> u64 {
    let hi = T0_U64_MAX;
    if g >= SYM_CAP {
        fail_at(1, 0);
    }
    if ty_kind[gv_ty[g]] == TYK_U8 {
        hi = 255;
    }
    let vr = sf_vrng[g];
    if vr != 0 {
        hi = sf_min(hi, vr - 1);
    }
    return sf_min(hi, in_var_hi(g));
}

// Track scalar global g as a local in this function.
@total fn sf_gtrack(g: u64) -> u64 {
    if g >= SYM_CAP {
        fail_at(1, 0);
    }
    if sf_loc[g] != 0 {
        return 0;
    }
    sf_set(g, 3, 0, sf_ghi(g));
    let ic1 = sf_ver[g];
    if ic1 >= T0_U64_MAX {
        fail_at(1, 0);
    }
    sf_ver[g] = ic1 + 1;
    if sf_ngl < SF_GL {
        sf_gls[sf_ngl] = g;
        sf_ngl = sf_ngl + 1;
    }
    return 0;
}

// A call may store any global: tracked ones go back to their range.
@total fn sf_gh() -> u64 {
    let i = 0;
    while i < sf_ngl fuel SF_GL {
        let g = sf_gls[i];
        if g >= SYM_CAP {
            fail_at(1, 0);
        }
        if sf_loc[g] == 3 {
            sf_set(g, 3, 0, sf_ghi(g));
            let ic2 = sf_ver[g];
            if ic2 >= T0_U64_MAX {
                fail_at(1, 0);
            }
            sf_ver[g] = ic2 + 1;
        }
        i = i + 1;
    }
    return 0;
}

// Whether tokens s..e hold a call.
@total fn sf_has_call(s: u64, e: u64) -> u64 {
    let t = sf_nct(s);
    if e > MAX_TOK {
        fail_at(1, 0);
    }
    let q = 0;
    while t < e && t + 1 < e && q < MAX_TOK fuel MAX_TOK {
        q = q + 1;
        if tok_kind[t] == TK_IDENT && sf_isp(t + 1, P_LP) {
            return 1;
        }
        t = sf_nct(t + 1);
    }
    return 0;
}

// A store breaks the range of v: 71, or the candidate is dropped.
@total fn sf_rng_bad(v: u64, line: u64) -> u64 {
    if v >= SYM_CAP {
        fail_at(1, 0);
    }
    if sf_vinf[v] {
        if sf_vbad[v] == 0 {
            sf_vbad[v] = 1;
            let ic1 = sf_nbad;
            if ic1 >= T0_U64_MAX {
                fail_at(1, 0);
            }
            sf_nbad = ic1 + 1;
        }
        return 0;
    }
    return sf_viol(71, line);
}

// Candidate ranges from A[g] (g a scalar global) and B[A[...]] (A a
// global array), for globals without an initializer or a @range.
fn sf_cands() -> u64 {
    let t = 0;
    while t < MAX_TOK && t + 3 < t0_n_tok fuel MAX_TOK {
        if sf_tk(t) == TK_IDENT && sf_isp(t + 1, P_LS) && gv_def[sf_ts(t)] && ty_kind[gv_ty[sf_ts(t)]] == TYK_ARR && sf_tk(t + 2) == TK_IDENT && t > 0 && !sf_isp(t - 1, P_DOT) {
            let l = ty_b[gv_ty[sf_ts(t)]];
            let x = sf_ts(t + 2);
            if gv_def[x] && sf_vrng[x] == 0 && l < T0_U64_MAX {
                let k = ty_kind[gv_ty[x]];
                if (k == TYK_U64 && sf_isp(t + 3, P_RS)) || (k == TYK_ARR && sf_isp(t + 3, P_LS) && sf_isp(sf_match(t + 3) + 1, P_RS)) {
                    sf_vinf[x] = 2;
                    if l + 1 > sf_bnd2[x] {
                        sf_bnd2[x] = l + 1;
                    }
                }
            }
        }
        t = t + 1;
    }
    // Globals with an initializer keep no candidate.
    t = 0;
    while t < MAX_TOK && t + 3 < t0_n_tok fuel MAX_TOK {
        if sf_iskw(t, S_VAR) && sf_tk(t + 1) == TK_IDENT && sf_vinf[sf_ts(t + 1)] {
            let e = t + 3;
            if sf_isp(e, P_LS) {
                e = sf_match(e) + 1;
            } else {
                e = e + 1;
            }
            if sf_isp(e, P_EQ) {
                sf_vinf[sf_ts(t + 1)] = 0;
            }
        }
        t = t + 1;
    }
    t = 0;
    while t < t0_n_tok fuel MAX_TOK {
        if tok_kind[t] == TK_IDENT {
            let x = sf_ts(t);
            if sf_vinf[x] == 2 {
                sf_vinf[x] = 1;
                sf_vrng[x] = sf_bnd2[x];
            } else if sf_vinf[x] != 1 {
                sf_vinf[x] = 0;
            }
        }
        t = t + 1;
    }
    return 0;
}

// Rounds of walks, each collecting the arguments of every call under the
// previous round's parameter ranges (the first assumes none), so each
// round's ranges hold for every call.
fn sf_param_ranges() -> u64 {
    sf_infer = 1;
    let r = 0;
    while r < 3 fuel 3 {
        let i = 0;
        while i < n_fl fuel SF_FN {
            sf_jn[i] = 0;
            i = i + 1;
        }
        sf_pcol = 1;
        let k = 0;
        while k < sf_nord fuel SF_FN {
            sf_walk(sf_ord[k]);
            k = k + 1;
        }
        sf_pcol = 0;
        i = 0;
        while i < n_fl && i < SF_PKN / SF_PK fuel SF_FN {
            sf_pok[i] = sf_jn[i] && sf_orig[sf_fs(i)] != 0;
            let p = 0;
            while p < SF_PK fuel SF_PK {
                sf_plo[i * SF_PK + p] = sf_jlo[i * SF_PK + p];
                sf_phi[i * SF_PK + p] = sf_jhi[i * SF_PK + p];
                p = p + 1;
            }
            i = i + 1;
        }
        r = r + 1;
    }
    sf_infer = 0;
    return 0;
}

// Drop broken candidates until the rest hold.
fn sf_infer_ranges() -> u64 {
    sf_cands();
    sf_infer = 1;
    let it = 0;
    while it < 16 fuel 16 {
        sf_nbad = 0;
        let k = 0;
        while k < sf_nord fuel SF_FN {
            sf_walk(sf_ord[k]);
            k = k + 1;
        }
        if sf_nbad == 0 {
            break;
        }
        let t = 0;
        while t < t0_n_tok fuel MAX_TOK {
            if sf_tk(t) == TK_IDENT && sf_vbad[sf_ts(t)] {
                let c_ndrop = sf_ndrop;
                if c_ndrop >= T0_U64_MAX {
                    fail_at(1, 0);
                }
                sf_ndrop = c_ndrop + 1;
                sf_vrng[sf_ts(t)] = 0;
                sf_vinf[sf_ts(t)] = 0;
                sf_vbad[sf_ts(t)] = 0;
            }
            t = t + 1;
        }
        it = it + 1;
    }
    if sf_nbad != 0 {
        // Not settled: no inferred range.
        let t = 0;
        while t < t0_n_tok fuel MAX_TOK {
            if sf_tk(t) == TK_IDENT && sf_vinf[sf_ts(t)] {
                sf_vrng[sf_ts(t)] = 0;
                sf_vinf[sf_ts(t)] = 0;
            }
            t = t + 1;
        }
    }
    sf_infer = 0;
    let t = 0;
    while t < t0_n_tok fuel MAX_TOK {
        if sf_tk(t) == TK_IDENT && sf_vinf[sf_ts(t)] == 1 {
            sf_vinf[sf_ts(t)] = 3;
            let c_ninf = sf_ninf;
            if c_ninf >= T0_U64_MAX {
                fail_at(1, 0);
            }
            sf_ninf = c_ninf + 1;
        }
        t = t + 1;
    }
    return 0;
}

@total fn sf_rel_add(a: u64, b: u64, strict: u64) -> u64 {
    if sf_nrl < SF_REL {
        if a >= SYM_CAP || b >= SYM_CAP {
            fail_at(1, 0);
        }
        sf_rls[sf_nrl] = strict;
        sf_rlg[sf_nrl] = 0;
        sf_rla[sf_nrl] = a;
        sf_rlb[sf_nrl] = b;
        sf_rlva[sf_nrl] = sf_ver[a];
        sf_rlvb[sf_nrl] = sf_ver[b];
        sf_nrl = sf_nrl + 1;
    }
    return 0;
}

// a + d <= b (a, b locals; region.tl's span facts use d > 1).
@total fn sf_rel_d(a: u64, b: u64, d: u64) -> u64 {
    sf_rel_add(a, b, 0);
    if sf_nrl != 0 && sf_rla[sf_nrl - 1] == a && sf_rlb[sf_nrl - 1] == b {
        sf_rls[sf_nrl - 1] = d;
    }
    return 0;
}

// The largest d with a + d <= b known, plus one (0: none).
@total fn sf_rel_max(a: u64, b: u64) -> u64 {
    let best = 0;
    let i = 0;
    while i < sf_nrl fuel SF_REL {
        if sf_rla[i] == a && sf_rlb[i] == b {
            if a >= SYM_CAP || b >= SYM_CAP {
                fail_at(1, 0);
            }
            let r1 = sf_rls[i];
            if r1 >= T0_U64_MAX {
                fail_at(1, 0);
            }
            if sf_rlva[i] == sf_ver[a] && sf_rlvb[i] == sf_ver[b] && r1 + 1 > best {
                best = r1 + 1;
            }
        }
        i = i + 1;
    }
    return best;
}

// a + b (k SF_FIT_SUM) or a * b (k SF_FIT_MUL) is known to fit in a u64:
// kept as the relation a to b + k, which no a <= b query matches.
@total fn sf_fit_add(a: u64, b: u64, k: u64) -> u64 {
    if sf_nrl < SF_REL {
        if a >= SYM_CAP || b >= SYM_CAP || k > SF_FIT_MUL {
            fail_at(1, 0);
        }
        sf_rls[sf_nrl] = 0;
        sf_rlg[sf_nrl] = 0;
        sf_rla[sf_nrl] = a;
        sf_rlb[sf_nrl] = b + k;
        sf_rlva[sf_nrl] = sf_ver[a];
        sf_rlvb[sf_nrl] = sf_ver[b];
        sf_nrl = sf_nrl + 1;
    }
    return 0;
}

// a + b <= m is known (a, b and m locals: a fit guard "a > m - b" failed,
// whose m - b was computed without a trap): kept as the relation a to
// b + SF_FIT_BND, which no a <= b or fit query matches.
@total fn sf_bnd_add(a: u64, b: u64, m: u64) -> u64 {
    if sf_nrl < SF_REL {
        if a >= SYM_CAP || b >= SYM_CAP || m >= SYM_CAP {
            fail_at(1, 0);
        }
        sf_rls[sf_nrl] = m;
        sf_rlg[sf_nrl] = 0;
        sf_rla[sf_nrl] = a;
        sf_rlb[sf_nrl] = b + SF_FIT_BND;
        sf_rlva[sf_nrl] = sf_ver[a];
        sf_rlvb[sf_nrl] = sf_ver[b];
        sf_rlvm[sf_nrl] = sf_ver[m];
        sf_nrl = sf_nrl + 1;
    }
    return 0;
}

// Whether a + b <= m is known, in either order (none of the three
// assigned since).
@total fn sf_bnd(a: u64, b: u64, m: u64) -> u64 {
    if a >= SYM_CAP || b >= SYM_CAP || m >= SYM_CAP {
        return 0;
    }
    let i = 0;
    while i < sf_nrl fuel SF_REL {
        let x = sf_rla[i];
        let y = sf_rlb[i];
        if sf_rls[i] == m && ((x == a && y == b + SF_FIT_BND) || (x == b && y == a + SF_FIT_BND)) {
            let yb = a;
            if x == a {
                yb = b;
            }
            if x >= SYM_CAP || yb >= SYM_CAP {
                fail_at(1, 0);
            }
            if sf_rlva[i] == sf_ver[x] && sf_rlvb[i] == sf_ver[yb] && sf_rlvm[i] == sf_ver[m] {
                return 1;
            }
        }
        i = i + 1;
    }
    return 0;
}

// Whether a + b (or a * b, by k) is known to fit, in either order (both
// locals, neither assigned since).
@total fn sf_fits(a: u64, b: u64, k: u64) -> u64 {
    if a >= SYM_CAP || b >= SYM_CAP || k > SF_FIT_MUL {
        return 0;
    }
    let i = 0;
    while i < sf_nrl fuel SF_REL {
        let x = sf_rla[i];
        let y = sf_rlb[i];
        if (x == a && y == b + k) || (x == b && y == a + k) {
            let yb = a;
            if x == a {
                yb = b;
            }
            if x >= SYM_CAP || yb >= SYM_CAP {
                fail_at(1, 0);
            }
            if sf_rlva[i] == sf_ver[x] && sf_rlvb[i] == sf_ver[yb] {
                return 1;
            }
        }
        i = i + 1;
    }
    return 0;
}

// The five-token atom x > K - y (or x > K / y) assumed false, or x <= K - y
// (x <= K / y) assumed true, K one token: x + y (x * y) is at most K, which
// the condition computed without a trap, so it fits.
@total fn sf_atom_fit(s: u64, pos: u64) -> u64 {
    if s >= MAX_TOK - 5 {
        fail_at(1, 0);
    }
    if tok_kind[s] != TK_IDENT || tok_kind[s + 4] != TK_IDENT {
        return 0;
    }
    if tok_kind[s + 2] != TK_IDENT && tok_kind[s + 2] != TK_NUM {
        return 0;
    }
    if !((pos == 0 && sf_isp(s + 1, P_GT)) || (pos != 0 && sf_isp(s + 1, P_LE))) {
        return 0;
    }
    let k = 0;
    if sf_isp(s + 3, P_MINUS) {
        k = SF_FIT_SUM;
    } else if sf_isp(s + 3, P_SLASH) {
        k = SF_FIT_MUL;
    } else {
        return 0;
    }
    let x = tok_val[s];
    let y = tok_val[s + 4];
    if x >= SYM_CAP || y >= SYM_CAP {
        fail_at(1, 0);
    }
    if sf_loc[x] == 0 || sf_loc[y] == 0 || cy_stale(x) || cy_stale(y) {
        return 0;
    }
    sf_fit_add(x, y, k);
    // K a local too: x + y <= K (region.tl's fit-guard sub-spans).
    let m = tok_val[s + 2];
    if k == SF_FIT_SUM && tok_kind[s + 2] == TK_IDENT && m < SYM_CAP {
        if sf_loc[m] != 0 && sf_loc[m] != 3 && sf_loc[x] != 3 && sf_loc[y] != 3 && !cy_stale(m) {
            sf_bnd_add(x, y, m);
        }
    }
    return 0;
}

// Whether a <= b is known (both locals, neither assigned since).
@total fn sf_rel(a: u64, b: u64) -> u64 {
    return sf_rel2(a, b, 0);
}

// a <= b, or a < b when strict.
@total fn sf_rel2(a: u64, b: u64, strict: u64) -> u64 {
    let i = 0;
    while i < sf_nrl fuel SF_REL {
        if sf_rla[i] == a && sf_rlb[i] == b {
            if a >= SYM_CAP || b >= SYM_CAP {
                fail_at(1, 0);
            }
            if sf_rlva[i] == sf_ver[a] && sf_rlvb[i] == sf_ver[b] && sf_rls[i] >= strict {
                return 1;
            }
        }
        i = i + 1;
    }
    return 0;
}

// Every local assigned or declared in tokens s..e loses its facts.
@total fn sf_havoc(s: u64, e: u64) -> u64 {
    es_mhavoc(s, e);
    // sf_nxt steps forward, so q never reaches MAX_TOK first.
    let t = sf_nxt(s);
    let q = 0;
    while t < e && t < T0_TOK1 && q < MAX_TOK fuel MAX_TOK {
        q = q + 1;
        if tok_kind[t] == TK_IDENT && t > 0 {
            let x = tok_val[t];
            if x >= SYM_CAP {
                fail_at(1, 0);
            }
            if sf_loc[x] == 3 && sf_isp(t + 1, P_EQ) && !sf_isp(t - 1, P_DOT) {
                sf_set(x, 3, 0, sf_ghi(x));
                let v = sf_ver[x];
                if v >= T0_U64_MAX {
                    fail_at(1, 0);
                }
                sf_ver[x] = v + 1;
            } else if sf_loc[x] == 4 && ((sf_isp(t + 1, P_EQ) && !sf_isp(t - 1, P_DOT)) || sf_iskw(t - 1, S_LET)) {
                sf_assign(x, 0, T0_U64_MAX);
            } else if sf_loc[x] != 0 && ((sf_isp(t + 1, P_EQ) && !sf_isp(t - 1, P_DOT)) || sf_iskw(t - 1, S_LET)) {
                sf_assign(x, 0, cy_hi(x));
            }
        }
        t = sf_nxt(t + 1);
    }
    return 0;
}

// A one-token term's interval in sf_rlo / sf_rhi; 1 when the token is a
// local.
@total fn sf_term(t: u64) -> u64 {
    sf_rlo = 0;
    sf_rhi = T0_U64_MAX;
    if t >= MAX_TOK {
        fail_at(1, 0);
    }
    if tok_kind[t] == TK_NUM {
        sf_rlo = tok_val[t];
        sf_rhi = sf_rlo;
        return 0;
    }
    if tok_kind[t] != TK_IDENT {
        return 0;
    }
    let s = tok_val[t];
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    if sf_loc[s] == 0 && cn_def[s] == 0 && sf_gscalar(s) && t > 0 && !sf_isp(t - 1, P_DOT) && !sf_isp(t + 1, P_LS) && !sf_isp(t + 1, P_DOT) {
        sf_gtrack(s);
    }
    if sf_loc[s] != 0 {
        sf_rlo = sf_vlo[s];
        sf_rhi = sf_vhi[s];
        return 1;
    }
    if cn_def[s] {
        sf_rlo = cn_val[s];
        sf_rhi = sf_rlo;
    } else if gv_def[s] && ty_kind[gv_ty[s]] == TYK_U8 {
        sf_rhi = 255;
    }
    let vr = sf_vrng[s];
    if gv_def[s] && vr != 0 {
        sf_rhi = sf_min(sf_rhi, vr - 1);
    }
    return 0;
}

// x op t, t in [tlo, thi].
@total fn sf_constrain(x: u64, op: u64, tlo: u64, thi: u64) -> u64 {
    if x >= SYM_CAP {
        fail_at(1, 0);
    }
    let lo = sf_vlo[x];
    let hi = sf_vhi[x];
    if op == P_LT {
        if thi == 0 {
            lo = 1;
            hi = 0;
        } else if thi - 1 < hi {
            hi = thi - 1;
        }
    } else if op == P_LE {
        hi = sf_min(hi, thi);
    } else if op == P_GT {
        if tlo == T0_U64_MAX {
            lo = 1;
            hi = 0;
        } else if tlo + 1 > lo {
            lo = tlo + 1;
        }
    } else if op == P_GE {
        lo = sf_max(lo, tlo);
    } else if op == P_EQEQ {
        lo = sf_max(lo, tlo);
        hi = sf_min(hi, thi);
    } else if op == P_NE {
        if tlo == thi {
            if lo == tlo && lo < T0_U64_MAX {
                lo = lo + 1;
            }
            if hi == tlo && hi > 0 {
                hi = hi - 1;
            }
        }
    }
    sf_set(x, sf_loc[x], lo, hi);
    // A when-clause open on x may now hold (tl0c/ensures.tl).
    es_narrowed(x);
    return 0;
}

@total fn sf_cmp_op(op: u64) -> u64 {
    return op == P_LT || op == P_LE || op == P_GT || op == P_GE || op == P_EQEQ || op == P_NE;
}

@total fn sf_negate(op: u64) -> u64 {
    if op == P_LT {
        return P_GE;
    }
    if op == P_GE {
        return P_LT;
    }
    if op == P_LE {
        return P_GT;
    }
    if op == P_GT {
        return P_LE;
    }
    if op == P_EQEQ {
        return P_NE;
    }
    return P_EQEQ;
}

@total fn sf_flip(op: u64) -> u64 {
    if op == P_LT {
        return P_GT;
    }
    if op == P_GT {
        return P_LT;
    }
    if op == P_LE {
        return P_GE;
    }
    if op == P_GE {
        return P_LE;
    }
    return op;
}

// The fact a op b (one token each), or its negation.
@total fn sf_cmp_fact(a: u64, op0: u64, b: u64, pos: u64) -> u64 {
    let op = op0;
    if pos == 0 {
        op = sf_negate(op0);
    }
    let al = sf_term(a);
    let alo = sf_rlo;
    let ahi = sf_rhi;
    let bl = sf_term(b);
    if a >= MAX_TOK || b >= MAX_TOK {
        fail_at(1, 0);
    }
    let blo = sf_rlo;
    let bhi = sf_rhi;
    // A @capacity counter a later call in the condition may store.
    if al && cy_stale(tok_val[a]) {
        al = 0;
    }
    if bl && cy_stale(tok_val[b]) {
        bl = 0;
    }
    if al {
        if a >= MAX_TOK {
            fail_at(1, 0);
        }
        sf_constrain(tok_val[a], op, blo, bhi);
    }
    if bl {
        if b >= MAX_TOK {
            fail_at(1, 0);
        }
        sf_constrain(tok_val[b], sf_flip(op), alo, ahi);
    }
    if al && bl {
        if a >= MAX_TOK {
            fail_at(1, 0);
        }
        let x = tok_val[a];
        if b >= MAX_TOK {
            fail_at(1, 0);
        }
        let y = tok_val[b];
        if op == P_LT || op == P_LE || op == P_EQEQ {
            sf_rel_add(x, y, op == P_LT);
        }
        if op == P_GT || op == P_GE || op == P_EQEQ {
            sf_rel_add(y, x, op == P_GT);
        }
    }
    return 0;
}

// One atom of a condition, tokens s..e.
fn sf_atom(s: u64, e: u64, pos: u64) -> u64 {
    return sf_atom_d(ASM_MAX_DEPTH, s, e, pos);
}

// sf_atom with a depth budget dep, which the call-depth trap bounds anyway.
@rec(ASM_MAX_DEPTH) fn sf_atom_d(dep: u64, s: u64, e: u64, pos: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    t0_deep();
    if e <= s {
        return 0;
    }
    if e - s == 5 {
        // Region facts (tl0c/region.tl) from a five-token atom.
        rg_atom5(s, pos);
        sf_atom_fit(s, pos);
    }
    if sf_isp(s, P_LP) && sf_match(s) == e - 1 {
        return sf_assume_d(dep - 1, s + 1, e - 1, pos);
    }
    if sf_isp(s, P_BANG) {
        if e - s == 2 {
            return sf_atom_d(dep - 1, s + 1, e, pos == 0);
        }
        if sf_isp(s + 1, P_LP) && sf_match(s + 1) == e - 1 {
            return sf_assume_d(dep - 1, sf_cadd(s, 2), e - 1, pos == 0);
        }
        return 0;
    }
    if e - s == 1 {
        if s >= MAX_TOK {
            fail_at(1, 0);
        }
        if sf_tk(s) == TK_IDENT && sf_loc[sf_ts(s)] != 0 && !cy_stale(sf_tv(s)) {
            let x = tok_val[s];
            if pos {
                sf_constrain(x, P_NE, 0, 0);
            } else {
                sf_constrain(x, P_EQEQ, 0, 0);
            }
        }
        return 0;
    }
    if e - s == 3 && sf_tk(s + 1) == TK_P && sf_cmp_op(sf_tv(s + 1)) {
        if s >= MAX_TOK - 1 {
            fail_at(1, 0);
        }
        sf_cmp_fact(s, tok_val[s + 1], s + 2, pos);
        return 0;
    }
    // L op R with x or x + K (x a local, K a literal) on one side and any
    // expression on the other: x gets the other side's interval, less K.
    let d = 0;
    let t = s;
    let k = 0;
    if e > MAX_TOK {
        fail_at(1, 0);
    }
    while t < e && k == 0 fuel MAX_TOK {
        if sf_isp(t, P_LP) || sf_isp(t, P_LS) {
            if d >= T0_U64_MAX {
                fail_at(1, 0);
            }
            d = d + 1;
        } else if sf_isp(t, P_RP) || sf_isp(t, P_RS) {
            if d == 0 {
                return 0;
            }
            d = d - 1;
        } else if d == 0 && sf_tk(t) == TK_P && sf_cmp_op(sf_tv(t)) {
            k = t;
        }
        t = t + 1;
    }
    if k == 0 {
        return 0;
    }
    let op = sf_tv(k);
    if pos == 0 {
        op = sf_negate(op);
    }
    let x = sf_offx(s, k);
    let kk = sf_offk;
    if x != SF_NONE && sf_span_d(dep - 1, k + 1, e) {
        sf_cmp_off(x, kk, op, sf_rlo, sf_rhi);
    }
    x = sf_offx(k + 1, e);
    kk = sf_offk;
    if x != SF_NONE && sf_span_d(dep - 1, s, k) {
        sf_cmp_off(x, kk, sf_flip(op), sf_rlo, sf_rhi);
    }
    return 0;
}

var sf_offk: u64;

// Tokens s..e as x or x + K, x a local: x (K in sf_offk), else SF_NONE.
@total fn sf_offx(s: u64, e: u64) -> u64 {
    if s >= MAX_TOK {
        fail_at(1, 0);
    }
    if tok_kind[s] != TK_IDENT {
        return SF_NONE;
    }
    let v = tok_val[s];
    if v >= SYM_CAP {
        fail_at(1, 0);
    }
    if sf_loc[v] == 0 {
        return SF_NONE;
    }
    sf_offk = 0;
    if e == s + 1 {
        return tok_val[s];
    }
    if e == s + 3 && sf_isp(s + 1, P_PLUS) {
        if s >= MAX_TOK - 2 {
            fail_at(1, 0);
        }
        if tok_kind[s + 2] == TK_NUM {
            sf_offk = tok_val[s + 2];
            return tok_val[s];
        }
    }
    return SF_NONE;
}

// The interval of tokens a..b as one operand of a comparison, walked
// quietly; 0 (and the full interval) when they are not exactly one.
fn sf_span(a: u64, b: u64) -> u64 {
    return sf_span_d(ASM_MAX_DEPTH, a, b);
}

// sf_span with a depth budget dep, which the call-depth trap bounds anyway.
@rec(ASM_MAX_DEPTH) fn sf_span_d(dep: u64, a: u64, b: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    let st = tp;
    let q = sf_quiet;
    let ec = sf_ecost;
    sf_quiet = 1;
    tp = a;
    sf_val(sf_expr_d(dep - 1, 4));
    let ok = tp == b;
    tp = st;
    sf_quiet = q;
    sf_ecost = ec;
    if ok == 0 {
        sf_top();
    }
    return ok;
}

// The interval of the one token at a (a name or a number), walked quietly;
// 0 (and the full interval) when it is not one operand.
fn sf_span1(a: u64) -> u64 {
    return sf_span1_d(ASM_MAX_DEPTH, a);
}

// sf_span1 with a depth budget dep, which the call-depth trap bounds anyway.
@rec(ASM_MAX_DEPTH) fn sf_span1_d(dep: u64, a: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    let st = tp;
    let q = sf_quiet;
    let ec = sf_ecost;
    sf_quiet = 1;
    tp = a;
    sf_val(sf_unary_d(dep - 1));
    let ok = tp == sf_cadd(a, 1);
    tp = st;
    sf_quiet = q;
    sf_ecost = ec;
    if ok == 0 {
        sf_top();
    }
    return ok;
}

// x + K op t, t in [tlo, thi], and x + K did not overflow.
@total fn sf_cmp_off(x: u64, kk: u64, op: u64, tlo: u64, thi: u64) -> u64 {
    if kk == 0 {
        return sf_constrain(x, op, tlo, thi);
    }
    if op == P_LT || op == P_LE || op == P_EQEQ {
        if thi < kk || (op == P_LT && thi == kk) {
            // x + K < K or x + K <= t < K: no such x.
            if x >= SYM_CAP {
                fail_at(1, 0);
            }
            sf_set(x, sf_loc[x], 1, 0);
            return 0;
        }
        let lo = 0;
        if op == P_EQEQ && tlo >= kk {
            lo = tlo - kk;
        }
        if op == P_EQEQ {
            sf_constrain(x, P_GE, lo, lo);
            return sf_constrain(x, P_LE, thi - kk, thi - kk);
        }
        return sf_constrain(x, op, 0, thi - kk);
    }
    if (op == P_GT || op == P_GE) && tlo >= kk {
        return sf_constrain(x, op, tlo - kk, tlo - kk);
    }
    return 0;
}

// A holding disjunction of equalities on one local, tokens s..e: each
// disjunct is the three tokens "x == K" with the same local x and K one
// number or name (no call in between can change x), so x lies in the join
// of the Ks' intervals (v == 27 || v == 28: v in [27, 28]). Any other
// disjunction gives nothing (tests/safety ok_or_eq, reject_or_eq).
fn sf_or_eq(s: u64, e: u64) -> u64 {
    if e >= MAX_TOK || s >= MAX_TOK || e < s + 7 {
        return 0;
    }
    if sf_tk(s) != TK_IDENT {
        return 0;
    }
    let x = tok_val[s];
    let lo = T0_U64_MAX;
    let hi = 0;
    let t = s;
    while t < e && t < MAX_TOK - 3 fuel MAX_TOK {
        if sf_tk(t) != TK_IDENT || tok_val[t] != x || !sf_isp(t + 1, P_EQEQ) || t + 3 > e {
            return 0;
        }
        if t + 3 < e && !sf_isp(t + 3, P_OROR) {
            return 0;
        }
        sf_term(t + 2);
        lo = sf_min(lo, sf_rlo);
        hi = sf_max(hi, sf_rhi);
        t = t + 4;
    }
    if t != e + 1 || sf_term(s) == 0 {
        return 0;
    }
    sf_constrain(x, P_GE, lo, lo);
    return sf_constrain(x, P_LE, hi, hi);
}

// Assume the condition in tokens s..e holds (pos) or fails: a holding
// conjunction gives each conjunct, a failing disjunction each negated
// disjunct; a holding disjunction only sf_or_eq's; anything else gives
// nothing.
fn sf_assume(s: u64, e: u64, pos: u64) -> u64 {
    return sf_assume_d(ASM_MAX_DEPTH, s, e, pos);
}

// sf_assume with a depth budget dep, which the call-depth trap bounds anyway.
@rec(ASM_MAX_DEPTH) fn sf_assume_d(dep: u64, s: u64, e: u64, pos: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    let d = 0;
    let t = s;
    let has_or = 0;
    if e > MAX_TOK {
        fail_at(1, 0);
    }
    // A ( or [ at the top steps to its closer (sf_mp): nothing inside
    // is at the top, and the count only comes back there.
    let q = 0;
    while t < e && q < MAX_TOK fuel MAX_TOK {
        q = q + 1;
        let j = MAX_TOK;
        if d == 0 && e <= t0_n_tok {
            j = sf_mp_at(t);
        }
        if j != MAX_TOK {
            if j >= e {
                d = 1;
                t = e;
            } else {
                t = j + 1;
            }
        } else {
            if sf_isp(t, P_LP) || sf_isp(t, P_LS) {
                if d >= T0_U64_MAX {
                    fail_at(1, 0);
                }
                d = d + 1;
            } else if sf_isp(t, P_RP) || sf_isp(t, P_RS) {
                if d == 0 {
                    // Not one condition (a stray closer): nothing assumed.
                    return 0;
                }
                d = d - 1;
            } else if d == 0 && sf_isp(t, P_OROR) {
                has_or = 1;
            }
            t = t + 1;
        }
    }
    if pos && has_or {
        // Only x == K1 || x == K2 ... says something (sf_or_eq).
        return sf_or_eq(s, e);
    }
    let sep = P_ANDAND;
    if pos == 0 {
        sep = P_OROR;
    }
    // The outermost condition bounds the calls that can stale a fact.
    let own = cy_cle == 0;
    if own {
        cy_cle = e;
    }
    d = 0;
    t = s;
    let a = s;
    if e > MAX_TOK {
        fail_at(1, 0);
    }
    q = 0;
    while t < e && q < MAX_TOK fuel MAX_TOK {
        q = q + 1;
        let j = MAX_TOK;
        if d == 0 && e <= t0_n_tok {
            j = sf_mp_at(t);
        }
        if j != MAX_TOK {
            if j >= e {
                d = 1;
                t = e;
            } else {
                t = j + 1;
            }
        } else {
            if sf_isp(t, P_LP) || sf_isp(t, P_LS) {
                if d >= T0_U64_MAX {
                    fail_at(1, 0);
                }
                d = d + 1;
            } else if sf_isp(t, P_RP) || sf_isp(t, P_RS) {
                if d == 0 {
                    // Not one condition (a stray closer): nothing assumed.
                    return 0;
                }
                d = d - 1;
            } else if d == 0 && sf_isp(t, sep) {
                cy_clb = a;
                sf_atom_d(dep - 1, a, t, pos);
                a = t + 1;
            }
            t = t + 1;
        }
    }
    cy_clb = a;
    sf_atom_d(dep - 1, a, e, pos);
    if own {
        cy_cle = 0;
    }
    return 0;
}

// ---- expressions ----

@total fn sf_top() -> u64 {
    sf_rlo = 0;
    sf_rhi = T0_U64_MAX;
    return 0;
}

// Finish a lazy result as an interval.
@total fn sf_val(k: u64) -> u64 {
    if k == SFK_NAME {
        let s = sf_rsym;
        if s >= SYM_CAP {
            fail_at(1, 0);
        }
        if sf_loc[s] != 0 {
            sf_pm[s] = 0;
            sf_rlo = sf_vlo[s];
            sf_rhi = sf_vhi[s];
            return 0;
        }
        if cn_def[s] {
            sf_rlo = cn_val[s];
            sf_rhi = sf_rlo;
            return 0;
        }
        sf_top();
        if gv_def[s] && ty_kind[gv_ty[s]] == TYK_U8 {
            sf_rhi = 255;
        }
        let vr = sf_vrng[s];
        if vr != 0 && sf_gscalar(s) {
            sf_rhi = sf_min(sf_rhi, vr - 1);
        }
        sf_rhi = sf_min(sf_rhi, in_name_hi(s));
        return 0;
    }
    if k == SFK_PLACE {
        sf_top();
        let rty = sf_rty;
        if rty >= MAX_TY {
            fail_at(1, 0);
        }
        if ty_kind[rty] == TYK_U8 {
            sf_rhi = 255;
        }
        if sf_prng != 0 {
            sf_rhi = sf_min(sf_rhi, sf_prng - 1);
        }
        sf_rhi = sf_min(sf_rhi, in_place_hi());
        es_cread();
    }
    return 0;
}

// The type of a lazy result used as a place (an indexed or field base).
@total fn sf_place_ty(k: u64) -> u64 {
    if k == SFK_NAME {
        let s = sf_rsym;
        if s >= SYM_CAP {
            fail_at(1, 0);
        }
        if gv_def[s] {
            return gv_ty[s];
        }
        return TY_U64;
    }
    if k == SFK_PLACE {
        return sf_rty;
    }
    return TY_U64;
}

// rlo/rhi = a op b, recording op's trap site; ls / rs: the operands' local
// symbols or SF_NONE.
fn sf_binop(op: u64, alo: u64, ahi: u64, blo: u64, bhi: u64, ls: u64, rs: u64, line: u64) -> u64 {
    if op == P_PLUS {
        let pi = ahi <= T0_U64_MAX - bhi;
        let ok = pi || sf_rgok || sf_fits(ls, rs, SF_FIT_SUM);
        sf_sitek(ok, line, 1);
        sf_pv_note(ok, pi == 0 && sf_rgok && sf_rgdf);
        if pi == 0 && sf_rgok && sf_quiet == 0 && sf_infer == 0 && sf_opt < MAX_TOK {
            sf_pvrg[sf_opt] = 1;
        }
        sf_rlo = sf_add64(alo, blo);
        sf_rhi = sf_add64(ahi, bhi);
        return 0;
    }
    if op == P_MINUS {
        let ok = alo >= bhi || sf_rgok;
        if ok == 0 && ls != SF_NONE && rs != SF_NONE && sf_rel(rs, ls) {
            ok = 1;
        }
        sf_sitek(ok, line, 2);
        sf_pv_note(ok, 0);
        if alo < bhi && sf_rgok && sf_quiet == 0 && sf_infer == 0 && sf_opt < MAX_TOK {
            sf_pvrg[sf_opt] = 1;
        }
        sf_rlo = 0;
        if alo >= bhi {
            sf_rlo = alo - bhi;
        }
        sf_rhi = 0;
        if ahi >= blo {
            sf_rhi = ahi - blo;
        }
        return 0;
    }
    if op == P_STAR {
        let okm = bhi == 0 || ahi <= T0_U64_MAX / bhi || sf_fits(ls, rs, SF_FIT_MUL);
        sf_sitek(okm, line, 3);
        sf_pv_note(okm, 0);
        sf_rlo = sf_mul64(alo, blo);
        sf_rhi = sf_mul64(ahi, bhi);
        return 0;
    }
    if op == P_SLASH {
        sf_sitek(blo >= 1, line, 4);
        sf_pv_note(blo >= 1, 0);
        sf_rlo = 0;
        if bhi != 0 {
            sf_rlo = alo / bhi;
        }
        let bd = sf_max(blo, 1);
        if bd == 0 {
            fail_at(1, 0);
        }
        sf_rhi = ahi / bd;
        return 0;
    }
    if op == P_PCT {
        sf_sitek(blo >= 1, line, 5);
        sf_pv_note(blo >= 1, 0);
        if ahi < blo {
            sf_rlo = alo;
            sf_rhi = ahi;
        } else {
            sf_rlo = 0;
            sf_rhi = 0;
            if bhi != 0 {
                sf_rhi = sf_min(ahi, bhi - 1);
            }
        }
        return 0;
    }
    if op == P_SHL {
        sf_sitek(bhi <= 63, line, 6);
        sf_pv_note(bhi <= 63, 0);
        sf_rlo = 0;
        sf_rhi = T0_U64_MAX;
        // An empty count interval (blo > bhi, a path its conditions rule
        // out) must not reach alo << blo.
        if bhi <= 63 && blo <= bhi && ahi <= (T0_U64_MAX >> bhi) {
            sf_rlo = alo << blo;
            sf_rhi = ahi << bhi;
        }
        return 0;
    }
    if op == P_SHR {
        sf_sitek(bhi <= 63, line, 7);
        sf_pv_note(bhi <= 63, 0);
        sf_rlo = 0;
        if bhi <= 63 {
            sf_rlo = alo >> bhi;
        }
        sf_rhi = 0;
        if blo <= 63 {
            sf_rhi = ahi >> blo;
        }
        return 0;
    }
    if op == P_AMP {
        sf_rlo = 0;
        sf_rhi = sf_min(ahi, bhi);
        return 0;
    }
    if op == P_PIPE {
        sf_rlo = sf_max(alo, blo);
        sf_rhi = sf_smear(sf_max(ahi, bhi));
        return 0;
    }
    if op == P_CARET {
        sf_rlo = 0;
        sf_rhi = sf_smear(sf_max(ahi, bhi));
        return 0;
    }
    sf_rlo = 0;
    sf_rhi = 1;
    return 0;
}

// Precedence climbing as gen_expr; the left operand of && / || is assumed
// (true / false) while its right operand is walked.
fn sf_expr(min: u64) -> u64 {
    return sf_expr_d(ASM_MAX_DEPTH, min);
}

// sf_expr with a depth budget dep, which the call-depth trap bounds anyway.
@rec(ASM_MAX_DEPTH) fn sf_expr_d(dep: u64, min: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    t0_deep();
    let s0 = tp;
    let k = sf_unary_d(dep - 1);
    let fk = rg_xk;
    let fv = rg_xv;
    let fl = rg_xl;
    let fr = rg_xr;
    let steps = 0;
    while steps < MAX_TOK fuel MAX_TOK {
        steps = steps + 1;
        let lv = gen_binop();
        if lv == 0 || lv < min {
            break;
        }
        let op = sf_tv(tp);
        let line = sf_tl(tp);
        let opt = tp;
        let ls = SF_NONE;
        if k == SFK_NAME {
            let s0 = sf_rsym;
            if s0 >= SYM_CAP {
                fail_at(1, 0);
            }
            if sf_loc[s0] != 0 {
                ls = s0;
            }
        }
        sf_val(k);
        let alo = sf_rlo;
        let ahi = sf_rhi;
        let c_tp = tp;
        if c_tp >= T0_U64_MAX {
            fail_at(1, 0);
        }
        tp = c_tp + 1;
        if op == P_ANDAND || op == P_OROR {
            let m = sf_nlg;
            let rm = sf_nrl;
            let nc = sf_ncall;
            let r0 = tp;
            sf_assume_d(dep - 1, s0, opt, op == P_ANDAND);
            sf_val(sf_expr_d(dep - 1, lv + 1));
            let r1 = tp;
            sf_undo(m);
            sf_nrl = rm;
            if sf_ncall != nc {
                // Only the right operand's callees' globals go back to
                // their range (the left one ran on every path).
                sf_gh_span(r0, r1);
            }
            sf_rlo = 0;
            sf_rhi = 1;
            rg_none();
        } else {
            let rt0 = tp;
            let k2 = sf_expr_d(dep - 1, lv + 1);
            let rs = SF_NONE;
            if k2 == SFK_NAME {
                let s2 = sf_rsym;
                if s2 >= SYM_CAP {
                    fail_at(1, 0);
                }
                if sf_loc[s2] != 0 {
                    rs = s2;
                }
            }
            // A span offset "x * K" (a word index): x and K (rg_mul).
            let ms = SF_NONE;
            let mk = 1;
            if op == P_PLUS && fk == RG_SPAN {
                ms = rg_mul(rt0, tp);
                mk = rg_mk;
            }
            sf_val(k2);
            // Region facts (tl0c/region.tl): an address plus an offset (the
            // left operand is the base when both have a form).
            let rk = rg_xk;
            if op == P_PLUS && fk != RG_NONE {
                if ms != SF_NONE {
                    rg_add(fk, fv, fl, fr, sf_rlo, sf_rhi, ms, mk);
                } else {
                    rg_add(fk, fv, fl, fr, sf_rlo, sf_rhi, rs, 1);
                }
            } else if op == P_PLUS && rk != RG_NONE {
                rg_add(rk, rg_xv, rg_xl, rg_xr, alo, ahi, ls, 1);
            } else if op == P_MINUS && (fk == RG_SPAN || fk == RG_AVAIL) {
                // A region address minus at most its offset's lower bound.
                if rg_sub(fk, fv, fl, fr, sf_rlo, sf_rhi) && alo < sf_rhi {
                    sf_rgok = rg_sub_ok();
                }
            } else {
                rg_none();
            }
            if op == P_PLUS && ahi > T0_U64_MAX - sf_rhi {
                sf_rgdf = rg_xk == RG_PARAM;
                sf_rgok = rg_add_ok();
            }
            sf_opt = opt;
            sf_binop(op, alo, ahi, sf_rlo, sf_rhi, ls, rs, line);
            sf_rgok = 0;
            sf_rgdf = 0;
        }
        fk = rg_xk;
        fv = rg_xv;
        fl = rg_xl;
        fr = rg_xr;
        k = SFK_VAL;
    }
    rg_xk = fk;
    rg_xv = fv;
    rg_xl = fl;
    rg_xr = fr;
    return k;
}

fn sf_unary() -> u64 {
    return sf_unary_d(ASM_MAX_DEPTH);
}

// sf_unary with a depth budget dep, which the call-depth trap bounds anyway.
@rec(ASM_MAX_DEPTH) fn sf_unary_d(dep: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    t0_deep();
    if eat_p(P_BANG) {
        sf_val(sf_unary_d(dep - 1));
        sf_rlo = 0;
        sf_rhi = 1;
        rg_none();
        return SFK_VAL;
    }
    let k = SFK_VAL;
    if sf_tk(tp) == TK_NUM {
        sf_rlo = sf_tv(tp);
        sf_rhi = sf_rlo;
        rg_none();
        let c_tp = tp;
        if c_tp >= T0_U64_MAX {
            fail_at(1, 0);
        }
        tp = c_tp + 1;
    } else if eat_p(P_LP) {
        k = sf_expr_d(dep - 1, 1);
        want_p(P_RP);
    } else {
        let n = p_ident();
        if eat_p(P_LP) {
            sf_call_d(dep - 1, n);
        } else {
            k = SFK_NAME;
            sf_rsym = n;
            rg_name(n);
        }
    }
    let steps = 0;
    while steps < MAX_TOK fuel MAX_TOK {
        steps = steps + 1;
        if tk_is_p(P_LS) {
            let line = sf_tl(tp);
            let c_tp = tp;
            if c_tp >= T0_U64_MAX {
                fail_at(1, 0);
            }
            tp = c_tp + 1;
            let t = sf_place_ty(k);
            let rg = 0;
            let ps = SF_NONE;
            if k == SFK_NAME {
                let s1 = sf_rsym;
                if s1 >= SYM_CAP {
                    fail_at(1, 0);
                }
                rg = sf_vrng[s1];
                ps = s1;
            } else if k == SFK_PLACE {
                rg = sf_prng;
                ps = sf_psym;
            }
            let rt = in_root(k);
            let wasn = k == SFK_NAME;
            let n = 0;
            let e = TY_U64;
            if t >= MAX_TY {
                fail_at(1, 0);
            }
            if ty_kind[t] == TYK_ARR {
                e = ty_a[t];
                n = ty_b[t];
            }
            sf_val(sf_expr_d(dep - 1, 1));
            want_p(P_RS);
            let okx = n != 0 && sf_rhi < n;
            sf_sitek(okx, line, 8);
            // Proven on every real walk: gen.tl t0_index leaves out the
            // bound check (sf_pvs at the "[").
            sf_opt = c_tp;
            sf_pv_note(okx, 0);
            k = SFK_PLACE;
            sf_rty = e;
            sf_prng = rg;
            in_set_root(rt);
            sf_psym = ps;
            // "G[I]" read: its cell fact (tl0c/ensures.tl es_cread).
            es_pcel = SF_NONE;
            if wasn {
                es_pcel = c_tp;
            }
        } else if eat_p(P_DOT) {
            es_pcel = SF_NONE;
            let t = sf_place_ty(k);
            let f = p_ident();
            let ft = TY_U64;
            if t >= MAX_TY {
                fail_at(1, 0);
            }
            if ty_kind[t] == TYK_STRUCT {
                let ta = ty_a[t];
                if ta >= SYM_CAP {
                    fail_at(1, 0);
                }
                let r = st_of[ta];
                if r != 0 {
                    let i = st_first[r - 1];
                    let e = i + st_nf[r - 1];
                    if e > MAX_FD {
                        fail_at(1, 0);
                    }
                    while i < e && fd_sym[i] != f fuel MAX_FD {
                        i = i + 1;
                    }
                    if i < e {
                        ft = fd_ty[i];
                    }
                }
            }
            in_field(k);
            k = SFK_PLACE;
            sf_rty = ft;
            sf_prng = 0;
            sf_psym = SF_NONE;
        } else {
            if k == SFK_PLACE {
                rg_none();
            }
            return k;
        }
    }
    return k;
}

// read or write(fd, b, off, len): gen traps unless off + len neither carries
// nor passes b's bytes (asm_sys_rw), so the site is proven when the bounds
// keep off + len within b. rwx, when not SF_NONE, bounds off + len itself
// (len was x - off).
@total fn sf_rw_ok(b: u64, base: u64, rwx: u64) -> u64 {
    if b >= SYM_CAP || base >= SF_ARGS - 3 || sf_loc[b] != 0 || gv_def[b] == 0 {
        return 0;
    }
    let t = gv_ty[b];
    if t >= MAX_TY || ty_kind[t] != TYK_ARR {
        return 0;
    }
    let a = ty_a[t];
    if a >= MAX_TY || ty_kind[a] != TYK_U8 {
        return 0;
    }
    let lim = ty_b[t];
    if rwx != SF_NONE {
        return rwx <= lim;
    }
    let oh = sf_ash[base + 2];
    let lh = sf_ash[base + 3];
    return oh <= lim && lh <= lim - oh;
}

// A syscall6 whose number (the argument at stack index base) is one value
// the table knows, with every buffer it passes the kernel inside a region
// (tl0c/region.tl) as long as the kernel may touch: close, dup2, fork,
// kill, exit and exit_group pass none; read and write (fd, b, n) n bytes at b
// (or b = x + y and n = m - y with x m bytes, rg_subspan_ok);
// pipe2 eight at fds; wait4 four at status, with no rusage; poll eight per
// pollfd; socket and listen none; accept and accept4 none (a zero address
// and length); connect and bind (fd, a, n) and setsockopt (fd, level, opt,
// v, n) n bytes at a or v; sendto and recvfrom (fd, b, n, flags) as write
// and read, with a zero address and length; sched_yield and getpid none;
// clock_gettime (clk, ts) sixteen at ts; nanosleep (req, rem) sixteen at
// req and a zero rem or sixteen at it; lseek, fsync, ftruncate,
// epoll_create1, eventfd2 and getppid none, fcntl none for its flag
// commands (F_GETFD to F_SETFL); pread and pwrite (fd, b, n, off) as read
// and write; fstat (fd, st) 144 at st; socketpair (d, t, p, sv) eight at
// sv; sched_getaffinity (pid, n, m) n bytes at m; epoll_ctl (ep, op, fd,
// ev) twelve at ev or a zero ev; epoll_wait (ep, ev, k, ms) twelve per
// event; clone with a constant flags word of CLONE_FILES, CLONE_PARENT
// and the exit signal only and no stack or id addresses (a fork that may
// share the file table or be its parent's sibling); open (path, flags,
// mode) and rename (from, to) with every path in a region of PATH_MAX
// (4096) bytes, which is as far as the kernel reads a path whatever its
// NUL, open's flags a constant of access mode, O_CREAT, O_EXCL, O_NOCTTY,
// O_TRUNC, O_APPEND, O_NONBLOCK, O_DSYNC, O_DIRECTORY, O_NOFOLLOW and
// O_CLOEXEC only (no O_PATH, O_TMPFILE or O_DIRECT) and its mode at most
// 07777; mmap read-only of a file (sf_mmap_ro), which maps new pages
// and touches none of ours, and mmap MAP_FIXED | MAP_PRIVATE (optionally
// MAP_POPULATE) of a file over n bytes at a region with n bytes, which
// replaces pages the program already owns. Others (execve: a path;
// writev, sendmsg, recvmsg: their iovecs point anywhere; other mmaps,
// munmap, mremap, mprotect: they unmap or remap pages regions rely on)
// stay raw.
fn sf_sys_ok(base: u64) -> u64 {
    if base >= SF_ARGS - 7 {
        return 0;
    }
    let v = sf_asl[base];
    if v != sf_ash[base] {
        return 0;
    }
    if v == 3 || v == 33 || v == 57 || v == 60 || v == 62 || v == 231 {
        return 1;
    }
    if v == 0 || v == 1 {
        return rg_span_ok(base + 2, base + 3, 0) || rg_subspan_ok(base + 2, base + 3);
    }
    if v == 293 {
        return rg_span_ok(base + 1, SF_NONE, 8);
    }
    if v == 61 {
        return sf_ash[base + 4] == 0 && rg_span_ok(base + 2, SF_NONE, 4);
    }
    if v == 7 {
        let k = sf_ash[base + 2];
        return k <= 1024 && rg_span_ok(base + 1, SF_NONE, k * 8);
    }
    if v == 41 || v == 50 {
        return 1;
    }
    if v == 43 || v == 288 {
        return sf_ash[base + 2] == 0 && sf_ash[base + 3] == 0;
    }
    if v == 42 || v == 49 {
        return rg_span_ok(base + 2, base + 3, 0);
    }
    if v == 54 {
        return rg_span_ok(base + 4, base + 5, 0);
    }
    if v == 44 || v == 45 {
        return sf_ash[base + 5] == 0 && sf_ash[base + 6] == 0 && (rg_span_ok(base + 2, base + 3, 0) || rg_subspan_ok(base + 2, base + 3));
    }
    if v == 24 || v == 39 {
        return 1;
    }
    if v == 228 {
        return rg_span_ok(base + 2, SF_NONE, 16);
    }
    if v == 35 {
        return rg_span_ok(base + 1, SF_NONE, 16) && (sf_ash[base + 2] == 0 || rg_span_ok(base + 2, SF_NONE, 16));
    }
    if v == 8 || v == 74 || v == 77 || v == 291 || v == 290 || v == 110 {
        return 1;
    }
    if v == 72 {
        return sf_asl[base + 2] >= 1 && sf_ash[base + 2] <= 4;
    }
    if v == 17 || v == 18 {
        return rg_span_ok(base + 2, base + 3, 0) || rg_subspan_ok(base + 2, base + 3);
    }
    if v == 5 {
        return rg_span_ok(base + 2, SF_NONE, 144);
    }
    if v == 53 {
        return rg_span_ok(base + 4, SF_NONE, 8);
    }
    if v == 204 {
        return rg_span_ok(base + 3, base + 2, 0);
    }
    if v == 233 {
        return sf_ash[base + 4] == 0 || rg_span_ok(base + 4, SF_NONE, 12);
    }
    if v == 232 {
        let k = sf_ash[base + 3];
        return k <= 1024 && rg_span_ok(base + 2, SF_NONE, k * 12);
    }
    if v == 2 {
        let f = sf_ash[base + 2];
        return rg_span_ok(base + 1, SF_NONE, 4096) && sf_asl[base + 2] == f && (f & 18446744073708822588) == 0 && sf_ash[base + 3] <= 4095;
    }
    if v == 82 {
        return rg_span_ok(base + 1, SF_NONE, 4096) && rg_span_ok(base + 2, SF_NONE, 4096);
    }
    if v == 9 {
        if sf_mmap_ro(base) {
            return 1;
        }
        let p = sf_ash[base + 3];
        let f = sf_ash[base + 4];
        return sf_asl[base + 3] == p && (p == 1 || p == 3) && sf_asl[base + 4] == f && (f == 18 || f == 32786) && rg_span_ok(base + 1, base + 2, 0);
    }
    if v == 56 {
        let f = sf_ash[base + 1];
        return sf_asl[base + 1] == f && (f & 18446744073709517568) == 0 && sf_ash[base + 2] == 0 && sf_ash[base + 3] == 0 && sf_ash[base + 4] == 0 && sf_ash[base + 5] == 0;
    }
    // getrandom(2) of (b, n, flags): n bytes at b (tl0c/det.tl's rand seams)
    if v == 318 {
        return rg_span_ok(base + 1, base + 2, 0) || rg_subspan_ok(base + 1, base + 2);
    }
    return 0;
}

// mmap(0, n, PROT_READ, flags, fd, off) at stack index base: no hint,
// read-only, flags a constant of MAP_SHARED or MAP_PRIVATE with at most
// MAP_NORESERVE and MAP_POPULATE besides (no MAP_FIXED or
// MAP_ANONYMOUS). The kernel maps fresh pages below 2^47 (no hint) or
// fails with -errno, at or above it; the result is a span of n bytes
// where a stable local holds it and is known below 2^47 (rg_let).
@total fn sf_mmap_ro(base: u64) -> u64 {
    if base >= SF_ARGS - 7 {
        return 0;
    }
    let p = sf_ash[base + 3];
    let f = sf_ash[base + 4];
    return sf_asl[base] == 9 && sf_ash[base] == 9 && sf_ash[base + 1] == 0 && sf_asl[base + 3] == p && p == 1 && sf_asl[base + 4] == f && ((f & 3) == 1 || (f & 3) == 2) && (f & 18446744073709502460) == 0;
}

// A call after "(": its arguments, cost and sites; rlo/rhi its result.
// The wide forms vcopy(d, s, n), vzero(d, n), viszero(a, n) and veq(a, b,
// n) (lex.tl; gen.tl t0_vop) touch the n bytes at each address argument,
// n their last argument: gen.tl compiles only a number or const in
// 16..256 there, so n is that value exactly here. Each address must hold n
// bytes in a region (tl0c/region.tl rg_raw, as load64's 8), else it is a
// raw access (sf_raw: a violation in a checked function).
fn sf_vop(n: u64, base: u64, na: u64, line: u64) -> u64 {
    let two = n == S_VCOPY || n == S_VEQ;
    let want = 2;
    if two {
        want = 3;
    }
    if na != want {
        sf_raw(line);
        return 0;
    }
    let k = base + na - 1;
    if k >= SF_ARGS {
        fail_at(1, 0);
    }
    let w = sf_ash[k];
    if sf_asl[k] != w || w < 16 || w > 256 {
        sf_raw(line);
        return 0;
    }
    if rg_raw(base, w) == 0 {
        sf_raw(line);
    } else if two && rg_raw(base + 1, w) == 0 {
        sf_raw(line);
    }
    return 0;
}

fn sf_call(n: u64) -> u64 {
    return sf_call_d(ASM_MAX_DEPTH, n);
}

// sf_call with a depth budget dep, which the call-depth trap bounds anyway.
@rec(ASM_MAX_DEPTH) fn sf_call_d(dep: u64, n: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    let line = sf_tl(sf_csub(tp, 1));
    let at = tp;
    let base = sf_asp;
    sf_halt_at(n, at, line);
    let na = 0;
    let a1 = 0;
    let a2 = 0;
    let bufr = 0;
    let bsym = 0;
    let rwb = SF_NONE;
    let rwo = SF_NONE;
    let rwx = SF_NONE;
    let bab = SF_NONE;
    let steps = 0;
    while steps < MAX_TOK && eat_p(P_RP) == 0 fuel MAX_TOK {
        steps = steps + 1;
        let ast = tp;
        let k = sf_expr_d(dep - 1, 1);
        let bs = SF_NONE;
        if k == SFK_NAME {
            let s3 = sf_rsym;
            if s3 >= SYM_CAP {
                fail_at(1, 0);
            }
            if na == 1 && sf_loc[s3] == 0 {
                rwb = s3;
            }
            if na == 0 && sf_loc[s3] == 0 {
                bab = s3;
            }
            if sf_loc[s3] != 0 || rg_giscap[s3] != 0 {
                // A local, or a runtime span's cap global (fixed while
                // the span global is nonzero: rg_gcap_ok).
                bs = s3;
            } else if na == 1 && sf_vrng[s3] != 0 {
                bufr = 1;
                bsym = s3;
            }
            if sf_loc[s3] == 0 && sf_vrng[s3] != 0 && sf_vinf[s3] == 0 && gv_def[s3] && ty_kind[gv_ty[s3]] == TYK_ARR {
                // A @range array's address (an argument or bufaddr) lets
                // raw stores break its promise: 71.
                sf_viol(71, line);
            }
            in_escape(sf_rsym);
        }
        sf_val(k);
        // the argument's upper bound, for @insns (tl0c/cost.tl)
        if sf_quiet == 0 && sf_infer == 0 && sf_kmode == 0 {
            ic_arg_note(ast, sf_rhi);
        }
        if na == 1 {
            a1 = sf_rhi;
        } else if na == 2 {
            a2 = sf_rhi;
        }
        if sf_asp == SF_ARGS {
            t0_lim(18);
        }
        sf_asl[sf_asp] = sf_rlo;
        sf_ash[sf_asp] = sf_rhi;
        sf_ass[sf_asp] = bs;
        rg_ak[sf_asp] = rg_xk;
        rg_av[sf_asp] = rg_xv;
        rg_ar[sf_asp] = rg_xr;
        rg_at[sf_asp] = ast;
        tn_arg_end(sf_asp, tp);
        sf_asp = sf_asp + 1;
        if na >= T0_U64_MAX {
            fail_at(1, 0);
        }
        if na == 2 && tp == sf_cadd(ast, 1) && sf_tk(ast) == TK_IDENT {
            rwo = sf_tv(ast);
        } else if na == 3 && rwo != SF_NONE && tp == sf_cadd(ast, 3) && sf_isp(sf_cadd(ast, 1), P_MINUS) && sf_tk(sf_cadd(ast, 2)) == TK_IDENT && sf_tv(sf_cadd(ast, 2)) == rwo {
            // x - off as the length after off: the checked - traps unless
            // off <= x, so off + len is exactly x.
            if sf_span1_d(dep - 1, ast) {
                rwx = sf_rhi;
            }
        }
        na = na + 1;
        if eat_p(P_COMMA) == 0 {
            want_p(P_RP);
            break;
        }
    }
    // sizes from input (tl0c/taint.tl)
    tn_call(n, base, na, line);
    if sf_user(n) || n == S_CALL2 {
        let c_ncall = sf_ncall;
        if c_ncall >= T0_U64_MAX {
            fail_at(1, 0);
        }
        sf_ncall = c_ncall + 1;
        es_call_pre(n, base, na);
        es_mcall(n);
        sf_gh_call(n);
    }
    if sf_user(n) && sf_pcol {
        if n >= SYM_CAP {
            fail_at(1, 0);
        }
        let j = sf_fn_of(n);
        let k = 0;
        while k < na && k < SF_PK && j < SF_PKN / SF_PK fuel SF_PK {
            if base >= SF_ARGS {
                fail_at(1, 0);
            }
            let ix = base + k;
            if ix >= SF_ARGS {
                fail_at(1, 0);
            }
            let lo = sf_asl[ix];
            let hi = sf_ash[ix];
            if sf_jn[j] {
                lo = sf_min(lo, sf_jlo[j * SF_PK + k]);
                hi = sf_max(hi, sf_jhi[j * SF_PK + k]);
            }
            sf_jlo[j * SF_PK + k] = lo;
            sf_jhi[j * SF_PK + k] = hi;
            k = k + 1;
        }
        sf_jn[j] = 1;
    }
    if sf_user(n) {
        if n >= SYM_CAP {
            fail_at(1, 0);
        }
        let j = sf_fn_of(n);
        let inner = sf_scc[j] == sf_scc[sf_cur] && sf_cyc[j] != 0;
        let c = SF_INF;
        if sf_inscc != 0 && sf_scc[j] == sf_inscc {
            // A call around a @rec cycle being re-walked.
            c = 0;
        } else if sf_done[j] {
            c = sf_cost[j];
            if sf_rec[j] {
                sf_crec = 1;
            }
        } else {
            sf_crec = 1;
        }
        if sf_kmode {
            if sf_inscc != 0 && sf_scc[j] == sf_inscc {
                sf_ecost = sf_sadd(sf_ecost, 1);
            }
        } else {
            sf_ecost = sf_sadd(sf_ecost, sf_sadd(1, c));
        }
        let a = sf_attr[n];
        in_call(j, base, na);
        if sf_ctot && (a & (SF_A_TOTAL | SF_A_TRUSTED)) == 0 && in_callee_ok(j) == 0 {
            sf_viol(66, line);
        }
        if (a & SF_A_REC) != 0 {
            if inner {
                // Around the cycle the depth (the first parameter) drops by
                // one at every call.
                if !(sf_p0 != SF_NONE && sf_tk(at) == TK_IDENT && sf_tv(at) == sf_p0 && sf_isp(sf_cadd(at, 1), P_MINUS) && sf_tk(sf_cadd(at, 2)) == TK_NUM && sf_tv(sf_cadd(at, 2)) == 1 && (sf_isp(sf_cadd(at, 3), P_COMMA) || sf_isp(sf_cadd(at, 3), P_RP))) {
                    sf_viol(69, line);
                }
            } else if na == 0 {
                // Into the cycle with a depth at most N.
                sf_viol(68, line);
            } else {
                if base >= SF_ARGS {
                    fail_at(1, 0);
                }
                if sf_ash[base] > sf_rbnd[n] {
                    sf_viol(68, line);
                }
            }
        }
        if (a & SF_A_PRE) != 0 {
            sf_pre_site(j, base, na, line);
        }
        sf_pv_cvisit(at);
        // refined parameters (tl0c/modes.tl): proven at every call (198)
        md_ty_site(j, base, na, line);
        rg_call(j, base, na, line);
        sf_pvat = MAX_TOK;
        sf_gd_call(j, base, na, sf_csub(at, 2));
        let cm = sf_nlg;
        cy_after(j);
        sf_cy_keep(cm);
        sf_asp = base;
        sf_top();
        if sf_rtok[j] && inner == 0 && !(sf_inscc != 0 && sf_scc[j] == sf_inscc) {
            sf_rlo = sf_rtlo[j];
            sf_rhi = sf_rthi[j];
        }
        rg_result(j);
        rg_rcall(j, base, na);
        if sf_rtok[j] && inner == 0 && !(sf_inscc != 0 && sf_scc[j] == sf_inscc) {
            sf_rlo = sf_rtlo[j];
            sf_rhi = sf_rthi[j];
        }
        // The callee's @ensures holds after it (tl0c/ensures.tl).
        es_call_post(j, base, na, at);
        return 0;
    }
    sf_asp = base;
    if sf_kmode == 0 {
        sf_ecost = sf_sadd(sf_ecost, 1);
    }
    if bufr && (n == S_READ || n == S_ARGV) {
        // A syscall fills a @range buffer with anything.
        sf_rng_bad(bsym, line);
    }
    sf_top();
    if n == S_SLT || n == S_CARRY {
        sf_rhi = 1;
    } else if n == S_MULHI && na == 2 {
        // The high word of a * b, floor(a * b / 2^64), is monotone in
        // both factors, so the bounds' own high words bound it exactly
        // (an unknown factor is [0, 2^64 - 1]). wmul, the low word, stays
        // the full range.
        if base >= SF_ARGS - 1 {
            fail_at(1, 0);
        }
        sf_rlo = mulhi(sf_asl[base], sf_asl[base + 1]);
        sf_rhi = mulhi(sf_ash[base], sf_ash[base + 1]);
    } else if n == S_SAR || n == S_ROTL || n == S_ROTR {
        sf_sitek(a1 <= 63, line, 9);
        // proven on every real walk: gen.tl leaves out the count check
        // (sf_pvs at the call's "(")
        sf_opt = sf_csub(at, 1);
        sf_pv_note(a1 <= 63, 0);
    } else if n == S_ADC || n == S_SBB {
        sf_sitek(a2 <= 1, line, 10);
    } else if n == S_LOAD8 {
        if rg_raw_rd(base) == 0 {
            sf_raw(line);
        }
        sf_rhi = 255;
    } else if n == S_STORE8 {
        sf_sitek(a1 <= 255, line, 11);
        sf_opt = sf_csub(at, 1);
        sf_pv_note(a1 <= 255, 0);
        if rg_raw(base, 1) == 0 {
            sf_raw(line);
        }
    } else if n == S_VCOPY || n == S_VZERO || n == S_VISZERO || n == S_VEQ {
        sf_vop(n, base, na, line);
        if n == S_VISZERO || n == S_VEQ {
            sf_rhi = 1;
        }
    } else if n == S_LOAD32 {
        if rg_raw(base, 4) == 0 {
            sf_raw(line);
        }
        sf_rhi = 4294967295;
    } else if n == S_STORE32 {
        sf_sitek(a1 <= 4294967295, line, 11);
        sf_opt = sf_csub(at, 1);
        sf_pv_note(a1 <= 4294967295, 0);
        if rg_raw(base, 4) == 0 {
            sf_raw(line);
        }
    } else if (n == S_LOAD64 || n == S_STORE64 || n == S_STORE64_NT) && rg_raw(base, 8) {
        // Inside a region (tl0c/region.tl).
    } else if n == S_EXIT || (n == S_SYSCALL6 && na == 7 && sf_sys_ok(base)) {
        // exit halts as asked; a syscall the table knows touches no memory
        // past its spans (sf_sys_ok).
    } else if n == S_LOAD64 || n == S_STORE64 || n == S_STORE64_NT || n == S_CALL2 || n == S_SYSCALL6 {
        if n == S_CALL2 {
            let cm = sf_nlg;
            cy_reset();
            sf_cy_keep(cm);
        }
        sf_raw(line);
    } else if n == S_ARENA || n == S_MMAP {
        // An allocation intrinsic: its contract is the bytes asked for,
        // fresh, mapped and below 2^47, or a halt when the arena or the
        // address space is exhausted (fail-stop, never a wrong address),
        // so the site is proven by the contract, as exit's is.
        sf_sitek(1, line, 12);
    } else if n == S_READ || n == S_WRITE || n == S_ARGV || n == S_MPROTECT || n == S_ARENA_RESERVE {
        sf_sitek((n == S_READ || n == S_WRITE) && na == 4 && sf_rw_ok(rwb, base, rwx), line, 12);
    }
    // Word facts (tl0c/ensures.tl).
    es_mbuiltin(n, base, na);
    if na == 1 && md_ghost_fn(n) {
        // ghost(e) is e to the proofs (tl0c/modes.tl): a ghost let's value
        // feeds a @pre as a ghost argument
        if base >= SF_ARGS {
            fail_at(1, 0);
        }
        sf_rlo = sf_asl[base];
        sf_rhi = sf_ash[base];
    }
    if n == S_ARENA || n == S_MMAP {
        // The arena is one hint-less mmap and arena_alloc traps past its
        // end, so an arena address is below SF_ADDR_TOP (2^47): a var with
        // @range(140737488355328) can hold one, and base + k * i proves.
        // mmap itself is hint-less and its stub traps on an error return.
        sf_rhi = SF_ADDR_TOP;
    }
    if n == S_SYSCALL6 {
        rg_mmt = 0;
    }
    if n == S_ARENA || n == S_MMAP {
        // arena_alloc(n) and mmap(n): n fresh bytes (or a halt)
        if base >= SF_ARGS {
            fail_at(1, 0);
        }
        rg_arena(sf_asl[base], sf_ass[base]);
    } else if n == S_SYSCALL6 && na == 7 && at >= 2 && sf_mmap_ro(base) {
        if base >= SF_ARGS - 7 {
            fail_at(1, 0);
        }
        rg_mmap(sf_csub(at, 2), sf_ass[base + 2]);
    } else if n == S_BUFADDR && na == 1 && bab < SYM_CAP && gv_def[bab] && ty_kind[gv_ty[bab]] == TYK_ARR {
        // bufaddr(g) of a global array: g's bytes, as g itself (rg_name).
        rg_none();
        rg_xk = RG_AVAIL;
        rg_xv = ty_size(gv_ty[bab]);
        rg_xl = 0;
    } else {
        rg_none();
    }
    return 0;
}

// The index of callee j's parameter s, or SF_NONE.
fn sf_pidx(j: u64, s: u64) -> u64 {
    if j >= MAX_FN {
        fail_at(1, 0);
    }
    let ft = fl_tok[j];
    if ft >= MAX_TOK {
        fail_at(1, 0);
    }
    let t = ft + 1;
    let k = 0;
    let steps = 0;
    while steps < MAX_TOK && !sf_isp(t, P_RP) fuel MAX_TOK {
        steps = steps + 1;
        if sf_tk(t) == TK_IDENT && sf_tv(t) == s && sf_isp(sf_cadd(t, 1), P_COLON) {
            return k;
        }
        if sf_isp(t, P_COMMA) {
            if k >= T0_U64_MAX {
                fail_at(1, 0);
            }
            k = k + 1;
        } else if sf_isp(t, P_LS) {
            t = sf_match(t);
        }
        if t >= T0_U64_MAX {
            fail_at(1, 0);
        }
        t = t + 1;
    }
    return SF_NONE;
}

// A @pre term of callee j (a parameter, number or const) at the call whose
// arguments start at base: its interval in sf_rlo / sf_rhi and its bare
// local in the caller (or SF_NONE); 0 when it is none of those.
fn sf_pre_term(j: u64, t: u64, base: u64, na: u64) -> u64 {
    sf_rsym = SF_NONE;
    if t >= MAX_TOK {
        fail_at(1, 0);
    }
    if tok_kind[t] == TK_NUM {
        sf_rlo = tok_val[t];
        sf_rhi = sf_rlo;
        return 1;
    }
    if tok_kind[t] != TK_IDENT {
        return 0;
    }
    let k = sf_pidx(j, tok_val[t]);
    if k != SF_NONE && k < na {
        if base >= SF_ARGS || k >= SF_ARGS {
            fail_at(1, 0);
        }
        let ix = base + k;
        if ix >= SF_ARGS {
            fail_at(1, 0);
        }
        sf_rlo = sf_asl[ix];
        sf_rhi = sf_ash[ix];
        sf_rsym = sf_ass[ix];
        if sf_rsym < SYM_CAP && sf_loc[sf_rsym] == 0 {
            // A cap global's symbol is only for span lengths.
            sf_rsym = SF_NONE;
        }
        return 1;
    }
    if cn_def[sf_ts(t)] {
        sf_rlo = cn_val[sf_ts(t)];
        sf_rhi = sf_rlo;
        return 1;
    }
    return 0;
}

// Whether a op b holds for the intervals (and the caller's relations
// between bare locals la, lb).
@total fn sf_pre_holds(op: u64, alo: u64, ahi: u64, la: u64, blo: u64, bhi: u64, lb: u64) -> u64 {
    let rel = la != SF_NONE && lb != SF_NONE;
    if op == P_LT {
        return ahi < blo || (rel && sf_rel2(la, lb, 1));
    }
    if op == P_LE {
        return ahi <= blo || (rel && sf_rel(la, lb));
    }
    if op == P_GT {
        return alo > bhi || (rel && sf_rel2(lb, la, 1));
    }
    if op == P_GE {
        return alo >= bhi || (rel && sf_rel(lb, la));
    }
    if op == P_EQEQ {
        return alo == ahi && blo == bhi && alo == blo;
    }
    return ahi < blo || alo > bhi;
}

// A call to a @pre function is a site: proven when every conjunct of the
// precondition holds for the arguments; unproven in a @total caller is 72.
fn sf_pre_site(j: u64, base: u64, na: u64, line: u64) -> u64 {
    if j >= MAX_FN {
        fail_at(1, 0);
    }
    let s = sf_pret[sf_fs(j)];
    let e = sf_match(sf_csub(s, 1));
    let ok = 1;
    let byrel = 0;
    let a = s;
    let t = s;
    if e >= MAX_TOK {
        fail_at(1, 0);
    }
    while t <= e fuel MAX_TOK {
        if t == e || sf_isp(t, P_ANDAND) {
            if t < a {
                fail_at(1, 0);
            }
            if t - a == 3 && sf_tk(a + 1) == TK_P && sf_cmp_op(sf_tv(a + 1)) && sf_pre_term(j, a, base, na) {
                let alo = sf_rlo;
                let ahi = sf_rhi;
                let la = sf_rsym;
                if sf_pre_term(j, a + 2, base, na) {
                    if sf_pre_holds(tok_val[a + 1], alo, ahi, la, sf_rlo, sf_rhi, sf_rsym) == 0 {
                        ok = 0;
                    } else if sf_pre_holds(tok_val[a + 1], alo, ahi, SF_NONE, sf_rlo, sf_rhi, SF_NONE) == 0 {
                        byrel = 1;
                    }
                } else {
                    ok = 0;
                }
            } else {
                ok = 0;
            }
            a = t + 1;
        }
        t = t + 1;
    }
    sf_pv_ub(j, ok);
    if sf_quiet || sf_infer {
        return 0;
    }
    if ok && byrel && sf_pvat < MAX_TOK {
        sf_pvpr[sf_pvat] = 1;
    }
    let ic2 = sf_ntr[sf_cur];
    if ic2 >= T0_U64_MAX {
        fail_at(1, 0);
    }
    sf_ntr[sf_cur] = ic2 + 1;
    if ok == 0 {
        let ic2 = sf_nun[sf_cur];
        if ic2 >= T0_U64_MAX {
            fail_at(1, 0);
        }
        sf_nun[sf_cur] = ic2 + 1;
        if sf_rep && sf_nus < SF_US {
            sf_usk[sf_nus] = 16;
            sf_usl[sf_nus] = line;
            sf_nus = sf_nus + 1;
        }
        if sf_ctot {
            sf_viol(72, line);
        }
    }
    return 0;
}

// Whether @pre's tokens s..e are conjuncts "p op t" with p a parameter
// (a local at the function's start) and t a number, const or parameter.
fn sf_pre_ok(s: u64, e: u64) -> u64 {
    let a = s;
    let t = s;
    if e >= MAX_TOK {
        fail_at(1, 0);
    }
    while t <= e fuel MAX_TOK {
        if t == e || sf_isp(t, P_ANDAND) {
            if !(sf_csub(t, a) == 3 && sf_tk(a) == TK_IDENT && sf_loc[sf_ts(a)] != 0 && sf_tk(a + 1) == TK_P && sf_cmp_op(sf_tv(a + 1))) {
                return 0;
            }
            let b = a + 2;
            if b >= MAX_TOK {
                fail_at(1, 0);
            }
            if !(sf_tk(b) == TK_NUM || (sf_tk(b) == TK_IDENT && (sf_loc[sf_ts(b)] != 0 || cn_def[sf_ts(b)]))) {
                return 0;
            }
            a = t + 1;
        }
        t = t + 1;
    }
    return 1;
}

// ---- statements ----

// Whether tokens from t are exactly a call to a @must function then ";".
@total fn sf_must_at(t: u64) -> u64 {
    if t >= MAX_TOK {
        fail_at(1, 0);
    }
    if tok_kind[t] != TK_IDENT || !sf_isp(t + 1, P_LP) {
        return 0;
    }
    let n = tok_val[t];
    if n >= SYM_CAP {
        fail_at(1, 0);
    }
    if sf_user(n) == 0 || (sf_attr[n] & SF_A_MUST) == 0 {
        return 0;
    }
    return sf_isp(sf_match(t + 1) + 1, P_SEMI);
}

// A pending @must result's violation, at its line.
@total fn sf_pm_viol(v: u64) -> u64 {
    if v == 0 {
        fail_at(1, 0);
    }
    sf_viol(64, v - 1);
    return 0;
}

// Local s gets a new binding or value: an unread @must result it held is
// dropped.
@total fn sf_unpend(s: u64) -> u64 {
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    if sf_pm[s] != 0 {
        // Unread on this path: an if's branch or a loop's body drops it
        // too (pending results are tracked per path, see sf_pm_join).
        sf_pm_viol(sf_pm[s]);
        sf_pm[s] = 0;
    }
    return 0;
}

// An expression statement (tokens s..e, not an assignment) throws its value
// away: a @must call in it whose result is not an argument of another call
// or an index is dropped.
fn sf_must_drop(s: u64, e: u64, line: u64) -> u64 {
    let t = s;
    if e > MAX_TOK {
        fail_at(1, 0);
    }
    let steps = 0;
    while steps < MAX_TOK && t < e fuel MAX_TOK {
        steps = steps + 1;
        if sf_tk(t) == TK_IDENT && sf_isp(t + 1, P_LP) {
            let n = sf_ts(t);
            if sf_user(n) && (sf_attr[n] & SF_A_MUST) != 0 {
                sf_viol(64, line);
            } else if pu_pure(n) {
                sf_viol(95, line);
            }
            t = sf_match(t + 1);
        } else if sf_isp(t, P_LS) {
            t = sf_match(t);
        }
        t = t + 1;
    }
    return 0;
}

fn sf_pend(s: u64, line: u64) -> u64 {
    if sf_quiet {
        return 0;
    }
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    if line >= T0_U64_MAX {
        fail_at(1, 0);
    }
    sf_pm[s] = line + 1;
    if sf_npm < SF_PM {
        sf_pms[sf_npm] = s;
        sf_npm = sf_npm + 1;
    }
    return 0;
}

// A statement's worst-case steps; sf_lastx: it was return, break or
// continue.
// Probe tables (error 128). A loop "while L < K && T[I] != 0 fuel F" walks
// the global table T from index I looking for an empty cell, and also stops
// when L reaches K: then T[I] is a live cell (the table is full). A store
// T[I] = v (v not 0) after it overwrote that cell silently (#460's full
// mempool index answered a lookup absent and dropped an insert). So a store
// T[I] = v after such a loop in the same function, I and L not assigned
// since, needs L < K proven there: the full-table halt the code writes
// ("if L == K { rt_fatal(..); }") or a return. Recorded per walk, PB_N at
// a time (the oldest goes).
const PB_N = 16;
var pb_t: [u64; PB_N];          // T's symbol + 1, 0 an empty record
var pb_i: [u64; PB_N];
var pb_iv: [u64; PB_N];
var pb_l: [u64; PB_N];
var pb_lv: [u64; PB_N];
var pb_k: [u64; PB_N];
var pb_fn: [u64; PB_N];
var pb_gs: [u64; PB_N];         // a guard "if T[I] == 0 {" (or "|| T[I] == e"): its block's span
var pb_ge: [u64; PB_N];
var pb_nx: u64;
var pb_ex: u64;                 // sf_pb_find: the store writes T[I] itself
var pb_h: [u8; PB_N];           // the full-table halt ran: "if L == K [&& T[I] != 0] { leave }"
var pb_ft: u64;                 // sf_pb_scan's finds: T, I, L, K
var pb_fi: u64;
var pb_fl: u64;
var pb_fk: u64;

// t is the start of a conjunct of a condition spanning [cs, ce): the
// condition's start or just after an &&.
@total fn sf_pb_at(t: u64, cs: u64) -> u64 {
    if t == cs {
        return 1;
    }
    if t == 0 {
        return 0;
    }
    return sf_isp(t - 1, P_ANDAND);
}

// The condition [cs, ce) is a probe "L < K && T[I] != 0" (more conjuncts
// allowed, no ||): sets pb_ft, pb_fi, pb_fl, pb_fk and returns 1, else 0.
fn sf_pb_scan(cs: u64, ce: u64) -> u64 {
    pb_ft = SF_NONE;
    pb_fl = SF_NONE;
    if ce >= MAX_TOK - 8 {
        return 0;
    }
    let q = cs;
    while q < ce fuel MAX_TOK {
        if sf_isp(q, P_OROR) {
            return 0;
        }
        if sf_tk(q) == TK_IDENT && sf_pb_at(q, cs) {
            let e = q + 6;
            if sf_isp(q + 1, P_LS) && sf_tk(q + 2) == TK_IDENT && sf_isp(q + 3, P_RS) && sf_isp(q + 4, P_NE) && sf_tk(q + 5) == TK_NUM && sf_tv(q + 5) == 0 && (e == ce || sf_isp(e, P_ANDAND)) {
                let tt = sf_ts(q);
                let ii = sf_ts(q + 2);
                if sf_loc[tt] == 0 && gv_def[tt] && sf_loc[ii] == 1 {
                    let ty = gv_ty[tt];
                    if ty >= MAX_TY {
                        fail_at(1, 0);
                    }
                    if ty_kind[ty] == TYK_ARR || ty_kind[ty] == TYK_ARRN {
                        pb_ft = tt;
                        pb_fi = ii;
                    }
                }
            }
            let f = q + 3;
            if sf_isp(q + 1, P_LT) && sf_loc[sf_ts(q)] == 1 && (f == ce || sf_isp(f, P_ANDAND)) {
                let kv = sf_tv(q + 2);
                if sf_tk(q + 2) == TK_NUM {
                    pb_fl = sf_ts(q);
                    pb_fk = kv;
                } else if sf_tk(q + 2) == TK_IDENT && kv < SYM_CAP && cn_def[kv] {
                    pb_fl = sf_ts(q);
                    pb_fk = cn_val[kv];
                }
            }
        }
        q = q + 1;
    }
    return pb_ft != SF_NONE && pb_fl != SF_NONE;
}

// Records the probe sf_pb_scan found, after its loop's walk.
fn sf_pb_put() -> u64 {
    if sf_quiet || sf_infer {
        return 0;
    }
    if pb_ft >= SYM_CAP || pb_fi >= SYM_CAP || pb_fl >= SYM_CAP {
        fail_at(1, 0);
    }
    let j = pb_nx & (PB_N - 1);
    pb_t[j] = pb_ft + 1;
    pb_i[j] = pb_fi;
    pb_iv[j] = sf_ver[pb_fi];
    pb_l[j] = pb_fl;
    pb_lv[j] = sf_ver[pb_fl];
    pb_k[j] = pb_fk;
    pb_fn[j] = sf_cur;
    pb_gs[j] = 1;
    pb_ge[j] = 0;
    pb_h[j] = 0;
    pb_nx = (pb_nx + 1) & (PB_N - 1);
    return 0;
}

// t starts "T [ I ] ==" for probe record j's table and index.
fn sf_pb_cell(t: u64, j: u64) -> u64 {
    if t >= MAX_TOK - 5 || j >= PB_N {
        return 0;
    }
    return sf_tk(t) == TK_IDENT && sf_ts(t) + 1 == pb_t[j] && sf_isp(t + 1, P_LS) && sf_tk(t + 2) == TK_IDENT && sf_ts(t + 2) == pb_i[j] && sf_isp(t + 3, P_RS) && sf_isp(t + 4, P_EQEQ);
}

// An if at token t (its condition's start) whose condition is "T[I] == 0"
// or "T[I] == 0 || T[I] == e" for a probe of this function, I unassigned
// since: its then block writes an empty cell or the key's own, so stores
// to T[I] inside it need no full-table halt. Records the block's span.
fn sf_pb_guard(t: u64) -> u64 {
    if t >= MAX_TOK - 16 {
        return 0;
    }
    let j = 0;
    while j < PB_N fuel PB_N {
        if pb_t[j] != 0 && pb_fn[j] == sf_cur && pb_iv[j] == sf_ver[pb_i[j]] && sf_pb_cell(t, j) && sf_tk(t + 5) == TK_NUM && sf_tv(t + 5) == 0 {
            let lb = t + 6;
            if sf_isp(lb, P_OROR) && sf_pb_cell(t + 7, j) {
                lb = t + 12;
                let q = 0;
                while q < 16 && !sf_isp(lb, P_LB) && !sf_isp(lb, P_ANDAND) && !sf_isp(lb, P_OROR) && lb < MAX_TOK - 1 fuel 16 {
                    lb = lb + 1;
                    q = q + 1;
                }
            }
            if sf_isp(lb, P_LB) {
                pb_gs[j] = lb;
                pb_ge[j] = sf_match(lb);
            }
        }
        j = j + 1;
    }
    return 0;
}

// An if at token t (its condition's start) whose condition is the
// full-table test "L == K" or "L == K && T[I] != 0" of probe record j
// (L and I unassigned since), else PB_N.
fn sf_pb_halt(t: u64) -> u64 {
    if t >= MAX_TOK - 12 {
        return PB_N;
    }
    let j = 0;
    while j < PB_N fuel PB_N {
        if pb_t[j] != 0 && pb_fn[j] == sf_cur && pb_iv[j] == sf_ver[pb_i[j]] && pb_lv[j] == sf_ver[pb_l[j]] && sf_tk(t) == TK_IDENT && sf_ts(t) == pb_l[j] && sf_isp(t + 1, P_EQEQ) {
            let kv = sf_tv(t + 2);
            let kk = (sf_tk(t + 2) == TK_NUM && kv == pb_k[j]) || (sf_tk(t + 2) == TK_IDENT && kv < SYM_CAP && cn_def[kv] && cn_val[kv] == pb_k[j]);
            if kk && sf_isp(t + 3, P_LB) {
                return j;
            }
            if kk && sf_isp(t + 3, P_ANDAND) && sf_tk(t + 4) == TK_IDENT && sf_ts(t + 4) + 1 == pb_t[j] && sf_isp(t + 5, P_LS) && sf_tk(t + 6) == TK_IDENT && sf_ts(t + 6) == pb_i[j] && sf_isp(t + 7, P_RS) && sf_isp(t + 8, P_NE) && sf_tk(t + 9) == TK_NUM && sf_tv(t + 9) == 0 && sf_isp(t + 10, P_LB) {
                return j;
            }
        }
        j = j + 1;
    }
    return PB_N;
}

// The probe record of this function a store T[..] = .. at token s writes
// through (a probe of T ran here before), its index + 1, or 0; pb_ex is 1
// when the store writes T[I] with I unassigned since the probe.
fn sf_pb_find(s: u64) -> u64 {
    pb_ex = 0;
    if s >= MAX_TOK - 5 {
        return 0;
    }
    if sf_tk(s) != TK_IDENT || !sf_isp(s + 1, P_LS) {
        return 0;
    }
    let tt = sf_ts(s);
    let j = 0;
    let r = 0;
    while j < PB_N fuel PB_N {
        if pb_t[j] == tt + 1 && pb_fn[j] == sf_cur {
            r = j + 1;
            if sf_tk(s + 2) == TK_IDENT && sf_ts(s + 2) == pb_i[j] && sf_isp(s + 3, P_RS) && sf_isp(s + 4, P_EQ) && pb_iv[j] == sf_ver[pb_i[j]] {
                pb_ex = 1;
                return r;
            }
        }
        j = j + 1;
    }
    return r;
}

// 128 for a store at token s (v not 0) through probe record r
// (sf_pb_find's) unless it writes T[I] itself and either sits in a guard
// block (sf_pb_guard) or has its loop's L < K proven, L unassigned since.
fn sf_pb_check(r: u64, ex: u64, s: u64, line: u64) -> u64 {
    if r == 0 || r > PB_N || sf_rhi == 0 {
        return 0;
    }
    let j = r - 1;
    if ex == 0 {
        return sf_viol(128, line);
    }
    if pb_h[j] || (pb_gs[j] <= s && s <= pb_ge[j]) {
        return 0;
    }
    let l = pb_l[j];
    if l >= SYM_CAP {
        fail_at(1, 0);
    }
    if sf_ver[l] != pb_lv[j] || sf_vhi[l] >= pb_k[j] {
        return sf_viol(128, line);
    }
    return 0;
}

fn sf_stmt() -> u64 {
    return sf_stmt_d(ASM_MAX_DEPTH);
}

// sf_stmt with a depth budget dep, which the call-depth trap bounds anyway.
@rec(ASM_MAX_DEPTH) fn sf_stmt_d(dep: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    let line = sf_tl(tp);
    sf_dvx = 0;
    if eat_kw(S_LET) {
        let n = p_ident();
        if eat_p(P_COLON) {
            sf_skip_ty();
        }
        want_p(P_EQ);
        let must = sf_must_at(tp);
        let ls = tp;
        sf_ecost = 0;
        sf_val(sf_expr(1));
        want_p(P_SEMI);
        sf_unpend(n);
        sf_bind(n, sf_rlo, sf_rhi);
        // A call's open when-clauses wait on n (tl0c/ensures.tl).
        es_let(n, ls, sf_csub(tp, 1));
        rg_lls = ls;
        rg_lle = sf_csub(tp, 1);
        rg_let(n);
        if must {
            sf_pend(n, line);
        }
        sf_lastx = 0;
        return sf_sadd(sf_unit, sf_ecost);
    }
    if eat_kw(S_IF) {
        sf_pb_guard(tp);
        let ph = sf_pb_halt(tp);
        let c = sf_if_d(dep - 1);
        if ph < PB_N && sf_iftx && pb_lv[ph] == sf_ver[pb_l[ph]] && pb_iv[ph] == sf_ver[pb_i[ph]] {
            pb_h[ph] = 1;
        }
        sf_lastx = sf_ifx;
        sf_dvx = sf_ifdv;
        return c;
    }
    if eat_kw(S_WHILE) {
        // A nested loop's scan reuses pb_f*: keep this loop's finds.
        let pb = sf_pb_scan(tp, sf_find_kw(tp, S_FUEL));
        let ft = pb_ft;
        let fi = pb_fi;
        let fl = pb_fl;
        let fk = pb_fk;
        let c = sf_while_d(dep - 1);
        if pb {
            pb_ft = ft;
            pb_fi = fi;
            pb_fl = fl;
            pb_fk = fk;
            sf_pb_put();
        }
        sf_lastx = 0;
        sf_dvx = 0;
        return c;
    }
    sf_ecost = 0;
    if eat_kw(S_RETURN) {
        if eat_p(P_SEMI) == 0 {
            // return f(...) of a function that never returns leaves too.
            let s0 = tp;
            sf_val(sf_expr(1));
            if sf_tk(s0) == TK_IDENT && sf_isp(sf_cadd(s0, 1), P_LP) && sf_match(sf_cadd(s0, 1)) == sf_csub(tp, 1) && sf_user(sf_tv(s0)) {
                sf_dvx = sf_noret[sf_fn_of(sf_ts(s0))];
            }
            want_p(P_SEMI);
            if s0 >= MAX_TOK {
                fail_at(1, 0);
            }
            // a return after a statement that leaves (sf_dead) is never
            // reached: it proves nothing and needs nothing
            rg_return(tok_line[s0], sf_dvx, sf_dead);
            if sf_dvx == 0 && sf_dead == 0 {
                sf_cretr = 1;
            }
            if sf_cret8 && sf_rhi > 255 {
                sf_rlo = 0;
                sf_rhi = 255;
            }
            if sf_dvx == 0 {
                sf_crlo = sf_min(sf_crlo, sf_rlo);
                sf_crhi = sf_max(sf_crhi, sf_rhi);
                // @ensures at this return (tl0c/ensures.tl): the value's
                // bare local, when it is one, keeps its relations.
                let rs = SF_NONE;
                if sf_tk(s0) == TK_IDENT && sf_isp(sf_cadd(s0, 1), P_SEMI) && sf_loc[sf_ts(s0)] != 0 {
                    rs = sf_ts(s0);
                } else if sf_tk(s0) == TK_IDENT {
                    // "return G[I];": the element's cell fact.
                    rs = es_crs(s0);
                }
                // A return past a statement that leaves (a call of a
                // function that never returns, as "rt_fatal(99); return 0;")
                // is not reached: it owes no clause.
                if sf_dead == 0 {
                    es_ret(tok_line[s0], sf_rlo, sf_rhi, rs);
                }
            }
        } else {
            rg_rbad = 1;
            if sf_dead == 0 {
                sf_cretr = 1;
            }
            let c_tl = sf_csub(tp, 1);
            if c_tl >= MAX_TOK {
                fail_at(1, 0);
            }
            rg_rnone(tok_line[c_tl]);
            sf_crlo = 0;
            sf_crhi = T0_U64_MAX;
            if sf_dead == 0 {
                es_ret(tok_line[c_tl], 0, T0_U64_MAX, SF_NONE);
            }
        }
        sf_lastx = 1;
        return sf_sadd(sf_unit, sf_ecost);
    }
    if eat_kw(S_CONTINUE) {
        // Back to the head: the state here joins the loop's invariant.
        if sf_lck != 0 && sf_lw_move(sf_lcb, sf_lck, sf_lccs, sf_lcce, sf_lcbe) != 0 {
            sf_lcmv = 1;
        }
        want_p(P_SEMI);
        sf_lastx = 1;
        return sf_unit;
    }
    if eat_kw(S_BREAK) {
        // Out of the loop: the state here joins the state after it.
        if sf_bkk != 0 {
            sf_ij_take(sf_bkb, sf_bkk);
        }
        want_p(P_SEMI);
        sf_lastx = 1;
        return sf_unit;
    }
    sf_lastx = 0;
    if sf_tk(tp) == TK_IDENT && sf_isp(sf_cadd(tp, 1), P_EQ) && sf_loc[sf_ts(tp)] != 0 && sf_loc[sf_ts(tp)] != 3 {
        let x = sf_ts(tp);
        let xt = tp;
        if xt >= MAX_TOK {
            fail_at(1, 0);
        }
        tp = xt + 2;
        let must = sf_must_at(tp);
        sf_val(sf_expr(1));
        want_p(P_SEMI);
        sf_unpend(x);
        let ov = sf_ver[x];
        sf_assign(x, sf_rlo, sf_rhi);
        // A @capacity counter is tracked as a local (tl0c/ensures.tl).
        es_assigned(x, xt, ov);
        es_let(x, xt + 2, sf_csub(tp, 1));
        if sf_loc[x] != 4 {
            cy_store(x, xt, sf_rhi, line);
        }
        if must {
            sf_pend(x, line);
        }
        return sf_sadd(sf_unit, sf_ecost);
    }
    let s0 = tp;
    let pbr = sf_pb_find(s0);
    let pbx = pb_ex;
    let k = sf_expr(1);
    let eqt = tp;
    if eat_p(P_EQ) {
        let t = TY_U64;
        let rg = 0;
        let rt = in_root(k);
        let tv = SF_NONE;
        let gs = SF_NONE;
        if k == SFK_PLACE {
            t = sf_rty;
            rg = sf_prng;
            tv = sf_psym;
        } else if k == SFK_NAME {
            let s5 = sf_rsym;
            if s5 >= SYM_CAP {
                fail_at(1, 0);
            }
            if gv_def[s5] {
                t = gv_ty[s5];
                rg = sf_vrng[s5];
                tv = s5;
                if sf_gscalar(s5) {
                    gs = s5;
                }
            }
        }
        sf_val(sf_expr(1));
        want_p(P_SEMI);
        sf_pb_check(pbr, pbx, s0, line);
        if t >= MAX_TY {
            fail_at(1, 0);
        }
        if ty_kind[t] == TYK_U8 {
            sf_sitek(sf_rhi <= 255, line, 13);
        }
        if rg != 0 && sf_rhi > rg - 1 {
            // A store must keep a @range var's promise, in every function.
            if tv != SF_NONE {
                sf_rng_bad(tv, line);
            } else {
                sf_viol(71, line);
            }
        }
        if k == SFK_NAME && tv != SF_NONE {
            rg_gstore(tv, line, sf_cadd(eqt, 1));
        }
        if gs != SF_NONE {
            let lo = sf_rlo;
            let hi = sf_min(sf_rhi, sf_ghi(gs));
            sf_gtrack(gs);
            sf_set(gs, 3, lo, hi);
            if gs >= SYM_CAP {
                fail_at(1, 0);
            }
            let c_ver = sf_ver[gs];
            if c_ver >= T0_U64_MAX {
                fail_at(1, 0);
            }
            sf_ver[gs] = c_ver + 1;
            es_assigned(gs, s0, c_ver);
        }
        if k == SFK_PLACE {
            // "G[I] = v;": the element's cell fact (tl0c/ensures.tl).
            es_cstore(s0, eqt, sf_csub(tp, 1), sf_rlo, sf_rhi);
        }
        in_store(rt, sf_rhi);
        es_mstore(k == SFK_PLACE, eqt, tv);
        return sf_sadd(sf_unit, sf_ecost);
    }
    sf_val(k);
    sf_must_drop(s0, tp, line);
    if sf_tk(s0) == TK_IDENT && sf_isp(sf_cadd(s0, 1), P_LP) && sf_match(sf_cadd(s0, 1)) == sf_csub(tp, 1) {
        let n = sf_ts(s0);
        if sf_user(n) {
            sf_lastx = sf_noret[sf_fn_of(n)];
        } else {
            sf_lastx = n == S_EXIT;
        }
        sf_dvx = sf_lastx;
    }
    want_p(P_SEMI);
    // A call to exit or to a function that never returns leaves too.
    sf_lastx = cy_dies_at(s0);
    return sf_sadd(sf_unit, sf_ecost);
}

fn sf_block() -> u64 {
    return sf_block_d(ASM_MAX_DEPTH);
}

// sf_block with a depth budget dep, which the call-depth trap bounds anyway.
@rec(ASM_MAX_DEPTH) fn sf_block_d(dep: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    want_p(P_LB);
    let c = 0;
    let lx = 0;
    let ended = 0;
    let dv = 0;
    let steps = 0;
    let dead = sf_dead;
    while steps < MAX_TOK && eat_p(P_RB) == 0 fuel MAX_TOK {
        steps = steps + 1;
        c = sf_sadd(c, sf_stmt_d(dep - 1));
        lx = sf_lastx;
        if sf_lastx && ended == 0 {
            ended = 1;
            dv = sf_dvx;
            sf_dead = 1;
        }
    }
    sf_dead = dead;
    sf_lastx = lx;
    sf_dvx = dv;
    return c;
}

// Whether tokens bs..be assign or declare a local named in cs..ce.
fn sf_clobbers(cs: u64, ce: u64, bs: u64, be: u64) -> u64 {
    let t = bs;
    if be > MAX_TOK {
        fail_at(1, 0);
    }
    while t < be fuel MAX_TOK {
        if sf_tk(t) == TK_IDENT && t > 0 && ((sf_isp(t + 1, P_EQ) && !sf_isp(t - 1, P_DOT)) || sf_iskw(t - 1, S_LET)) {
            let u = cs;
            if ce > MAX_TOK {
                fail_at(1, 0);
            }
            while u < ce fuel MAX_TOK {
                if sf_tk(u) == TK_IDENT && sf_tv(u) == sf_tv(t) {
                    return 1;
                }
                u = u + 1;
            }
        }
        t = t + 1;
    }
    return 0;
}

// A loop's next iteration reads what its condition or body (tokens s..e)
// names other than as an assignment's target: results pending there are
// read.
fn sf_loop_reads(s: u64, e: u64) -> u64 {
    if s == 0 {
        fail_at(1, 0);
    }
    let k = 0;
    while k < sf_npm fuel SF_PM {
        let x = sf_pms[k];
        if sf_pm[x] != 0 {
            let t = s;
            // Only x's positions (SF_IX_ALL).
            let fast = sf_tt_ok != 0 && x < SYM_CAP;
            let ok2 = 0;
            let oe = 0;
            if fast {
                ok2 = sf_ix_lb(SF_IX_ALL, x, s);
                oe = sf_ix_end(SF_IX_ALL, x);
                t = e;
                if ok2 < oe {
                    t = sf_ix_at(SF_IX_ALL, ok2);
                }
            }
            let q = 0;
            while t < e && q < MAX_TOK fuel MAX_TOK {
                q = q + 1;
                if t == 0 {
                    fail_at(1, 0);
                }
                if tok_kind[t] == TK_IDENT && tok_val[t] == x && !sf_isp(t + 1, P_EQ) && !sf_iskw(t - 1, S_LET) {
                    sf_pm[x] = 0;
                    break;
                }
                if fast {
                    if ok2 >= MAX_TOK {
                        fail_at(1, 0);
                    }
                    ok2 = ok2 + 1;
                    t = e;
                    if ok2 < oe {
                        t = sf_ix_at(SF_IX_ALL, ok2);
                    }
                } else {
                    t = t + 1;
                }
            }
        }
        k = k + 1;
    }
    return 0;
}

// Pending results are tracked per path: an if saves them at its start,
// walks the then block, saves what it left, restores the start for the
// else path (or the empty one) and joins: a result unread on either path
// is still pending after the if.
// Push the pending results of the list's first n entries; where they start.
@total fn sf_pm_save(n: u64) -> u64 {
    if n > SF_PM {
        fail_at(1, 0);
    }
    let b = sf_npv;
    let k = 0;
    while k < n fuel SF_PM {
        let x = sf_pms[k];
        if x >= SYM_CAP {
            fail_at(1, 0);
        }
        if sf_npv == SF_PMSV {
            t0_lim(18);
        }
        sf_pmsv[sf_npv] = sf_pm[x];
        sf_npv = sf_npv + 1;
        k = k + 1;
    }
    return b;
}

// Back to the state saved at b for the first p0 entries; the later ones up
// to n (bound since) were not pending. Later entries go first, so a symbol
// listed twice ends with its saved state.
fn sf_pm_restore(b: u64, p0: u64, n: u64) -> u64 {
    if n > SF_PM || p0 > n {
        fail_at(1, 0);
    }
    let k = n;
    while k > 0 fuel SF_PM {
        k = k - 1;
        let x = sf_pms[k];
        if x >= SYM_CAP {
            fail_at(1, 0);
        }
        if k >= p0 {
            sf_pm[x] = 0;
        } else {
            let ix = b + k;
            if ix >= SF_PMSV {
                fail_at(1, 0);
            }
            sf_pm[x] = sf_pmsv[ix];
        }
    }
    return 0;
}

// The token after the if statement whose then block opens at ce, through
// its else if / else chain.
fn sf_if_end(ce: u64) -> u64 {
    let r = sf_if_end_at(ce);
    // Each else if of the chain ends where it does (sf_ie), so a chain is
    // followed once, not once per else if.
    if sf_tt_ok != 0 && r < MAX_TOK {
        let c = ce;
        let steps = 0;
        while steps < MAX_TOK && c < sf_tt_lim && c < MAX_TOK && sf_ie[c] == 0 fuel MAX_TOK {
            steps = steps + 1;
            sf_ie[c] = r + 1;
            let e = sf_match(c) + 1;
            if sf_iskw(e, S_ELSE) && sf_iskw(e + 1, S_IF) {
                c = sf_find_p(e + 2, P_LB);
            } else {
                c = MAX_TOK;
            }
        }
    }
    return r;
}

// sf_ie[c] (0 past the table or before sf_tt_build).
@total fn sf_ie_at(c: u64) -> u64 {
    if sf_tt_ok == 0 || c >= sf_tt_lim || c >= MAX_TOK {
        return 0;
    }
    return sf_ie[c];
}

// sf_if_end's walk; an else if whose end sf_ie knows ends the chain there.
fn sf_if_end_at(ce: u64) -> u64 {
    let v = sf_ie_at(ce);
    if v != 0 {
        return v - 1;
    }
    let e = sf_match(ce) + 1;
    let steps = 0;
    while steps < MAX_TOK && sf_iskw(e, S_ELSE) fuel MAX_TOK {
        steps = steps + 1;
        if sf_iskw(e + 1, S_IF) {
            let c = sf_find_p(e + 2, P_LB);
            let v2 = sf_ie_at(c);
            if v2 != 0 {
                return v2 - 1;
            }
            e = sf_match(c) + 1;
        } else {
            return sf_match(e + 1) + 1;
        }
    }
    return e;
}

// Push the locals live now that tokens s..e assign (as sf_havoc finds
// them) onto the join stack; a local some let in s..e declares is left
// out (it loses its facts). Returns how many, or 0 with nothing pushed
// when they do not fit.
fn sf_ij_push(s: u64, e: u64) -> u64 {
    let b = sf_ijn;
    let t = sf_njt(s);
    if e > MAX_TOK {
        fail_at(1, 0);
    }
    let q = 0;
    while t < e && q < MAX_TOK fuel MAX_TOK {
        q = q + 1;
        if sf_tk(t) == TK_IDENT && t > 0 {
            let x = sf_ts(t);
            if sf_loc[x] != 0 && sf_isp(t + 1, P_EQ) && !sf_isp(t - 1, P_DOT) && !sf_iskw(t - 1, S_LET) {
                let i = b;
                while i < sf_ijn && sf_ijx[i] != x fuel SF_IJ {
                    i = i + 1;
                }
                if i == sf_ijn {
                    if sf_ijn == SF_IJ {
                        sf_ijn = b;
                        return 0;
                    }
                    if i >= SF_IJ {
                        fail_at(1, 0);
                    }
                    sf_ijx[i] = x;
                    sf_ijany[i] = 0;
                    sf_ijcap[i] = SF_NONE;
                    sf_ijn = sf_ijn + 1;
                }
            }
        }
        t = sf_njr(t);
    }
    let i = b;
    let n = t0_n_tok;
    while i < sf_ijn fuel SF_IJ {
        let t2 = sf_nxt(s);
        if e > MAX_TOK {
            fail_at(1, 0);
        }
        let x = sf_ijx[i];
        if sf_tt_ok != 0 && x < SYM_CAP && n > 0 {
            // A let of x whose name is below n (SF_IX_LET), then the
            // tokens from n - 1 on as before.
            if x != 0 && sf_ix_any(SF_IX_LET, x, s + 1, e + 1) {
                sf_ijx[i] = 0;
            }
            t2 = e;
            if s < e && e > n - 1 {
                t2 = sf_max(s, n - 1);
            }
        }
        let q2 = 0;
        while t2 < e && q2 < MAX_TOK fuel MAX_TOK {
            q2 = q2 + 1;
            if sf_iskw(t2, S_LET) && sf_tk(t2 + 1) == TK_IDENT && sf_tv(t2 + 1) == sf_ijx[i] {
                sf_ijx[i] = 0;
            }
            t2 = sf_nxt(t2 + 1);
        }
        i = i + 1;
    }
    let n2 = sf_ijn;
    if n2 < b {
        fail_at(1, 0);
    }
    return n2 - b;
}

// A branch reaches the end of the if: join its intervals in.
fn sf_ij_take(b: u64, k: u64) -> u64 {
    let i = b;
    let ie = sf_ijend(b, k);
    while i < ie fuel SF_IJ {
        let x = sf_ijx[i];
        if x != 0 {
            let lo = 0;
            let hi = T0_U64_MAX;
            if sf_loc[x] != 0 {
                lo = sf_vlo[x];
                hi = sf_vhi[x];
            }
            if lo <= hi {
                if sf_ijany[i] == 0 {
                    sf_ijlo[i] = lo;
                    sf_ijhi[i] = hi;
                    sf_ijany[i] = 1;
                } else {
                    sf_ijlo[i] = sf_min(sf_ijlo[i], lo);
                    sf_ijhi[i] = sf_max(sf_ijhi[i], hi);
                }
            }
        }
        i = i + 1;
    }
    return 0;
}

// Join the then path's state saved at b (first n entries) into the
// current one.
fn sf_pm_join(b: u64, n: u64) -> u64 {
    if n > SF_PM {
        fail_at(1, 0);
    }
    let k = 0;
    while k < n fuel SF_PM {
        let x = sf_pms[k];
        let ix = b + k;
        if x >= SYM_CAP || ix >= SF_PMSV {
            fail_at(1, 0);
        }
        if sf_pm[x] == 0 {
            sf_pm[x] = sf_pmsv[ix];
        }
        k = k + 1;
    }
    return 0;
}

// After the havoc: each joined local is in its join.
fn sf_ij_put(b: u64, k: u64) -> u64 {
    let i = b;
    let ie = sf_ijend(b, k);
    while i < ie fuel SF_IJ {
        let x = sf_ijx[i];
        if x != 0 && sf_ijany[i] != 0 && sf_loc[x] != 0 {
            sf_constrain(x, P_GE, sf_ijlo[i], sf_ijlo[i]);
            sf_constrain(x, P_LE, sf_ijhi[i], sf_ijhi[i]);
        }
        i = i + 1;
    }
    return 0;
}

// After "if": the condition's facts hold in the then block and their
// negation in the else block (or, with no else, on the way past the then
// block). After the if, a local a branch assigns is in the join of its
// intervals at the end of each branch that reaches it (a block that always
// leaves adds nothing), and the negation holds when the then block always
// leaves and there is no else.
fn sf_if() -> u64 {
    return sf_if_d(ASM_MAX_DEPTH);
}

// sf_if with a depth budget dep, which the call-depth trap bounds anyway.
@rec(ASM_MAX_DEPTH) fn sf_if_d(dep: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    t0_deep();
    let tp0 = tp;
    if tp0 == 0 {
        fail_at(1, 0);
    }
    let st = tp0 - 1;
    let cs = tp;
    let ce = sf_find_p(tp, P_LB);
    let b = sf_ijn;
    let k = sf_ij_push(st, sf_if_end(ce));
    es_ij_init(b, k);
    sf_ecost = 0;
    sf_val(sf_expr(1));
    let c = sf_sadd(sf_unit, sf_ecost);
    let m = sf_nlg;
    let rm = sf_nrl;
    let nc = sf_ncall;
    let pv = sf_npv;
    let p0 = sf_npm;
    let pb = sf_pm_save(p0);
    let efr = es_if_save();
    sf_assume(cs, ce, 1);
    es_cond(cs, ce, 1);
    let ct = sf_block_d(dep - 1);
    let tx = sf_lastx;
    let tdv = sf_dvx;
    let te = tp;
    if tx == 0 {
        sf_ij_take(b, k);
        es_ij_take(b, k);
    }
    let p1 = sf_npm;
    let pt = sf_pm_save(p1);
    sf_pm_restore(pb, p0, p1);
    // A @capacity counter the then-block stores keeps the join of the
    // branches' intervals rather than [0, N] (an evicting ring insert).
    let jx = cy_first(ce, tp);
    if jx > SYM_CAP {
        fail_at(1, 0);
    }
    if jx != 0 && sf_loc[jx - 1] == 4 {
        // A local that shadows the counter: the plain join of locals.
        jx = 0;
    }
    cy_jlo = T0_U64_MAX;
    cy_jhi = 0;
    if tx == 0 {
        cy_join(jx);
    }
    let jlo = cy_jlo;
    let jhi = cy_jhi;
    let nl = sf_nlg;
    sf_undo(m);
    sf_nrl = rm;
    // The else path starts from the state before the then block.
    sf_rebase(m, nl);
    es_if_else(efr);
    let ce2 = 0;
    let has_else = 0;
    let ex = 0;
    let edv = 0;
    if eat_kw(S_ELSE) {
        has_else = 1;
        sf_assume(cs, ce, 0);
        es_cond(cs, ce, 0);
        if eat_kw(S_IF) {
            ce2 = sf_if_d(dep - 1);
            ex = sf_ifx;
            edv = sf_ifdv;
            sf_ij_take(b, k);
            es_ij_take(b, k);
            jx = 0;
        } else {
            ce2 = sf_block_d(dep - 1);
            ex = sf_lastx;
            edv = sf_dvx;
            if sf_lastx == 0 {
                sf_ij_take(b, k);
                es_ij_take(b, k);
            }
            cy_jlo = jlo;
            cy_jhi = jhi;
            if jx != 0 && sf_loc[jx - 1] == 4 {
                jx = 0;
            }
            if sf_lastx == 0 {
                cy_join(jx);
            }
            jlo = cy_jlo;
            jhi = cy_jhi;
        }
        sf_undo(m);
        sf_nrl = rm;
    } else {
        sf_assume(cs, ce, 0);
        es_cond(cs, ce, 0);
        sf_ij_take(b, k);
        es_ij_take(b, k);
        if jx != 0 {
            cy_jlo = jlo;
            cy_jhi = jhi;
            cy_join(jx);
            jlo = cy_jlo;
            jhi = cy_jhi;
        }
        sf_undo(m);
        sf_nrl = rm;
    }
    sf_pm_join(pt, p1);
    sf_npv = pv;
    sf_havoc(st, tp);
    if sf_ncall != nc {
        sf_gh_span(st, tp);
    }
    if tx && ex == 0 && sf_clobbers(cs, ce, te, tp) == 0 {
        // Only the else path (or none) goes on, and it keeps the
        // condition's locals.
        sf_assume(cs, ce, 0);
        es_cond(cs, ce, 0);
    } else if ex && tx == 0 && sf_clobbers(cs, ce, ce, te) == 0 {
        sf_assume(cs, ce, 1);
        es_cond(cs, ce, 1);
    }
    sf_ifx = tx && ex;
    sf_iftx = tx;
    sf_ifdv = tdv && edv;
    if jx > SYM_CAP {
        fail_at(1, 0);
    }
    sf_ij_put(b, k);
    es_ij_put(b, k);
    es_if_done(efr);
    sf_ijn = b;
    if jx != 0 && jlo <= jhi && sf_loc[jx - 1] != 0 {
        sf_set(jx - 1, 1, jlo, jhi);
    }
    sf_ifx = tx && ex;
    sf_iftx = tx;
    sf_ifdv = tdv && edv;
    return sf_sadd(c, sf_max(ct, ce2));
}

// Whether no call can store global x: every store "x = ..." in the program
// lies in the loop body bs..be, or in the current function's body when no
// call cycle runs through it (a call cannot reenter it).
fn sf_gkept(x: u64, bs: u64, be: u64) -> u64 {
    let i = sf_cur;
    if i >= SF_FN {
        fail_at(1, 0);
    }
    let fs = bs;
    let fe = be;
    if sf_cyc[i] == 0 {
        fs = sf_bs[i];
        fe = sf_be[i];
    }
    let t = 1;
    let steps = 0;
    // Only x's positions before "=" (SF_IX_ASG).
    let fast = sf_tt_ok != 0 && x < SYM_CAP;
    let k = 0;
    let ke = 0;
    if fast {
        k = sf_ix_lb(SF_IX_ASG, x, 1);
        ke = sf_ix_end(SF_IX_ASG, x);
        t = MAX_TOK;
        if k < ke {
            t = sf_ix_at(SF_IX_ASG, k);
        }
    }
    while steps < MAX_TOK && t < MAX_TOK - 1 && t + 1 < t0_n_tok fuel MAX_TOK {
        steps = steps + 1;
        if t == 0 {
            fail_at(1, 0);
        }
        if tok_kind[t] == TK_IDENT && tok_val[t] == x && sf_isp(t + 1, P_EQ) && !sf_isp(t - 1, P_DOT) && (t < fs || t > fe) {
            return 0;
        }
        if fast {
            if k >= MAX_TOK {
                fail_at(1, 0);
            }
            k = k + 1;
            t = MAX_TOK;
            if k < ke {
                t = sf_ix_at(SF_IX_ASG, k);
            }
        } else {
            t = t + 1;
        }
    }
    return 1;
}

// The loop's proven iteration bound, or SF_NONE: a conjunct x < T or
// x <= T (or T > x, T >= x) of the condition (tokens cs..ce) where the
// body (bs..be) increments x by a literal K >= 1 once per iteration.
fn sf_iters(cs: u64, ce: u64, bs: u64, be: u64, wb: u64, wn: u64) -> u64 {
    let best = SF_NONE;
    // the first conjunct bounded by a parameter, and the bound of the
    // shapes only @insns reads (tl0c/cost.tl)
    ic_itp = 0;
    ic_fbp = 0;
    ic_itn = SF_NONE;
    // A continue skips the rest of the body, so the step counts only when it
    // comes before the first continue (it is top-level, so it runs first).
    let cpos = sf_find_kw(bs, S_CONTINUE);
    let d = 0;
    let t = cs;
    let a = cs;
    while t <= ce fuel MAX_TOK {
        if t < ce && (sf_isp(t, P_LP) || sf_isp(t, P_LS)) {
            if d >= T0_U64_MAX {
                fail_at(1, 0);
            }
            d = d + 1;
        } else if t < ce && (sf_isp(t, P_RP) || sf_isp(t, P_RS)) {
            if d == 0 {
                fail_at(1, 0);
            }
            d = d - 1;
        } else if t == ce || (d == 0 && sf_isp(t, P_ANDAND)) {
            if t < a {
                fail_at(1, 0);
            }
            if t - a == 3 && sf_tk(a + 1) == TK_P {
                let op = tok_val[a + 1];
                let xt = a;
                let tt = a + 2;
                if op == P_GT || op == P_GE {
                    xt = a + 2;
                    tt = a;
                    op = sf_flip(op);
                }
                let k = 0;
                if (op == P_LT || op == P_LE) && sf_tk(xt) == TK_IDENT && sf_loc[sf_ts(xt)] != 0 {
                    k = sf_inc_ok(tok_val[xt], bs, be, 0);
                    if cpos < be && sf_inc_at >= cpos {
                        k = 0;
                    }
                }
                // A decreasing local: T < x (T <= x), flipped back to x > T.
                let kd = 0;
                if (op == P_LT || op == P_LE) && sf_tk(tt) == TK_IDENT && sf_loc[sf_ts(tt)] != 0 {
                    kd = sf_inc_ok(tok_val[tt], bs, be, 1);
                    if cpos < be && sf_inc_at >= cpos {
                        kd = 0;
                    }
                }
                if kd != 0 {
                    // x steps down by kd while x > T (x >= T): from at most
                    // hi(x), at most ceil((hi(x) - lo(T)) / kd)
                    // (floor((hi(x) - lo(T)) / kd) + 1) iterations, none
                    // when hi(x) <= lo(T) (hi(x) < lo(T)).
                    sf_term(xt);
                    let tlo = sf_rlo;
                    sf_term(tt);
                    let xhi = sf_rhi;
                    let b = 0;
                    if xhi >= tlo {
                        let span = xhi - tlo;
                        b = span / kd;
                        if op == P_LE {
                            b = sf_add64(b, 1);
                        } else if span % kd != 0 {
                            if b >= T0_U64_MAX {
                                fail_at(1, 0);
                            }
                            b = b + 1;
                        }
                    }
                    best = sf_min(best, b);
                    // symbolically (by x's declaration) (tl0c/cost.tl
                    // ic_lin_dn): at most (V + r) / kd from x <= V, r = kd
                    // - 1 - lo(T) (kd - lo(T)), at least 0; with a numeric
                    // bound too only when no other conjunct gives one
                    let r = kd;
                    if op == P_LT {
                        r = kd - 1;
                    }
                    if tlo >= r {
                        r = 0;
                    } else {
                        r = r - tlo;
                    }
                    ic_lin_dn(tt, kd, r, cs, bs, be, !(b == SF_NONE || xhi >= T0_U64_MAX));
                }
                if k != 0 {
                    // x >= lo (its bound on entry, sf_wlo: the body only
                    // steps it up) steps by k while x < T (x <= T): at
                    // most ceil((hi(T) - lo) / k) (floor((hi(T) - lo) / k)
                    // + 1) iterations.
                    sf_term(tt);
                    let lo = 0;
                    if xt >= cs && xt - cs < wn {
                        let xd = xt - cs;
                        if wb >= SF_WLS || xd >= SF_WLS {
                            fail_at(1, 0);
                        }
                        let xi = wb + xd;
                        if xi >= SF_WLS {
                            fail_at(1, 0);
                        }
                        lo = sf_wlo[xi];
                    }
                    let h = 0;
                    if sf_rhi > lo {
                        h = sf_rhi - lo;
                    }
                    let b = h / k;
                    if op == P_LE {
                        b = sf_add64(b, 1);
                    } else if h % k != 0 {
                        if b >= T0_U64_MAX {
                            fail_at(1, 0);
                        }
                        b = b + 1;
                    }
                    best = sf_min(best, b);
                    // symbolically (tl0c/cost.tl ic_lin_up): at most
                    // (T + r) / k, r = k - 1 - lo (k - lo), at least 0
                    let r = k;
                    if op == P_LT {
                        r = k - 1;
                    }
                    if lo >= r {
                        r = 0;
                    } else {
                        r = r - lo;
                    }
                    // no bound on T but its type's: a local at most a
                    // size counts as that size
                    let bl = b;
                    if sf_rhi >= T0_U64_MAX {
                        bl = SF_NONE;
                    }
                    ic_lin_up(tt, k, r, bl);
                }
            } else if t - a == 5 {
                ic_cj5(a, cs, bs, be, cpos);
            }
            a = t + 1;
        }
        t = t + 1;
    }
    return best;
}

// The token of the step sf_inc_ok last accepted.
var sf_inc_at: u64;

// Fuel caps for a sum of steps: K1 + K2 + ... when every assignment of x
// in the body bs..be is a statement "x = x + Ki;" (Ki >= 1 a number or
// const) outside the body's nested loops, at any if depth and before or
// after a continue, and the body declares no x; else 0. A step under an if
// or behind a continue may not run, which only lowers x, so each pass
// through the body adds at most the sum, and the head sees at most fuel + 1
// passes. Needs the token index (sf_tt_ok); a global the walk tracks
// qualifies as in sf_inc_ok, only when no call in the body can store it.
fn sf_gain_ok(x: u64, bs: u64, be: u64) -> u64 {
    if x >= SYM_CAP {
        fail_at(1, 0);
    }
    if sf_tt_ok == 0 || bs >= be || be >= t0_n_tok || be >= MAX_TOK - 8 {
        return 0;
    }
    if sf_loc[x] == 3 && sf_has_call(bs, be) && sf_gkept(x, bs, be) == 0 {
        return 0;
    }
    let k = sf_ix_lb(SF_IX_ASG, x, bs);
    let ke = sf_ix_end(SF_IX_ASG, x);
    let sum = 0;
    while k < ke && k < MAX_TOK fuel MAX_TOK {
        let t = sf_ix_at(SF_IX_ASG, k);
        if t > be {
            return sum;
        }
        if t <= be {
            if t == 0 || t >= MAX_TOK - 8 {
                fail_at(1, 0);
            }
            if sf_iskw(t - 1, S_LET) {
                return 0;
            }
            if !(sf_isp(t - 1, P_SEMI) || sf_isp(t - 1, P_LB) || sf_isp(t - 1, P_RB)) || !sf_isp(t + 1, P_EQ) || sf_tk(t + 2) != TK_IDENT || sf_tv(t + 2) != x || !sf_isp(t + 3, P_PLUS) || !sf_isp(t + 5, P_SEMI) {
                return 0;
            }
            let kv = 0;
            if sf_tk(t + 4) == TK_NUM {
                kv = sf_tv(t + 4);
            } else if sf_tk(t + 4) == TK_IDENT && cn_def[sf_ts(t + 4)] {
                kv = cn_val[sf_ts(t + 4)];
            }
            if kv == 0 || kv > T0_U64_MAX - sum {
                return 0;
            }
            // A step inside a nested loop runs many times per pass.
            let w = sf_find_kw(bs + 1, S_WHILE);
            let q = 0;
            while w < t && q < MAX_TOK fuel MAX_TOK {
                let fk = sf_find_kw(w, S_FUEL);
                if fk >= MAX_TOK - 2 || w >= MAX_TOK - 1 {
                    return 0;
                }
                if t < sf_match(fk + 2) {
                    return 0;
                }
                w = sf_find_kw(w + 1, S_WHILE);
                q = q + 1;
            }
            sum = sum + kv;
        }
        k = k + 1;
    }
    return sum;
}

// K when the body bs..be assigns x exactly once, as a top-level
// "x = x + K;" ("x = x - K;" when dn) with K >= 1 a number or const, ahead
// of every continue, and declares no x; else 0. Sets sf_inc_at to the step's token. A global the walk tracks (sf_loc 3) qualifies only
// when no call in the body can store it (sf_gkept).
fn sf_inc_ok(x: u64, bs: u64, be: u64, dn: u64) -> u64 {
    if x >= SYM_CAP {
        fail_at(1, 0);
    }
    if sf_loc[x] == 3 && sf_has_call(bs, be) && sf_gkept(x, bs, be) == 0 {
        return 0;
    }
    let step = P_PLUS;
    if dn {
        step = P_MINUS;
    }
    let cnt = 0;
    let ok = 0;
    let d = 0;
    let t = bs;
    // In a block (bs its "{", be its "}"), only x's positions before "="
    // or after "let" (SF_IX_ASG), each at its depth below bs (sf_bd).
    let fast = sf_tt_ok != 0 && bs < be && be < t0_n_tok && sf_isp(bs, P_LB) && sf_match(bs) == be;
    let k = 0;
    let ke = 0;
    let bd0 = 0;
    if fast {
        if be >= MAX_TOK - 1 || bs >= be {
            fail_at(1, 0);
        }
        k = sf_ix_lb(SF_IX_ASG, x, bs);
        ke = sf_ix_end(SF_IX_ASG, x);
        bd0 = sf_bd[bs];
        t = be + 1;
        if k < ke {
            t = sf_ix_at(SF_IX_ASG, k);
        }
    }
    let q = 0;
    while t <= be && q < MAX_TOK fuel MAX_TOK {
        q = q + 1;
        if t == 0 {
            fail_at(1, 0);
        }
        if fast {
            if t >= MAX_TOK {
                fail_at(1, 0);
            }
            let bt = sf_bd[t];
            if bt < bd0 {
                fail_at(1, 0);
            }
            d = bt - bd0;
        }
        if sf_isp(t, P_LB) {
            if d >= T0_U64_MAX {
                fail_at(1, 0);
            }
            d = d + 1;
        } else if sf_isp(t, P_RB) {
            if d == 0 {
                fail_at(1, 0);
            }
            d = d - 1;
        } else if sf_tk(t) == TK_IDENT && sf_tv(t) == x && !sf_isp(t - 1, P_DOT) {
            if sf_iskw(t - 1, S_LET) {
                return 0;
            }
            if sf_isp(t + 1, P_EQ) {
                if cnt >= T0_U64_MAX {
                    fail_at(1, 0);
                }
                cnt = cnt + 1;
                if d == 1 && (sf_isp(t - 1, P_SEMI) || sf_isp(t - 1, P_LB) || sf_isp(t - 1, P_RB)) && sf_tk(t + 2) == TK_IDENT && sf_tv(t + 2) == x && sf_isp(t + 3, step) && sf_isp(t + 5, P_SEMI) {
                    let kv = 0;
                    if sf_tk(t + 4) == TK_NUM {
                        kv = sf_tv(t + 4);
                    } else if sf_tk(t + 4) == TK_IDENT && cn_def[sf_ts(t + 4)] {
                        kv = cn_val[sf_ts(t + 4)];
                    }
                    // A continue before the step could skip it.
                    if kv >= 1 && sf_has_kw(bs, t, S_CONTINUE) == 0 {
                        ok = kv;
                        sf_inc_at = t;
                    }
                }
            }
        }
        if fast {
            if k >= MAX_TOK {
                fail_at(1, 0);
            }
            k = k + 1;
            t = be + 1;
            if k < ke {
                t = sf_ix_at(SF_IX_ASG, k);
            }
        } else {
            t = t + 1;
        }
    }
    if cnt != 1 {
        return 0;
    }
    return ok;
}

// A high bound hi that moved, widened: the least T - 1 or T >= hi over
// the thresholds T, the numbers and consts of the loop condition (tokens
// cs..ce), its fuel (token ce + 1), those a <, <=, > or >= of the body (to
// be) takes and those an == or != compares x itself with ("x == K",
// "K != x"), else the type's top. A threshold is only a candidate: the walk
// keeps it only when the body's end lies inside it.
fn sf_lw_up(hi: u64, cs: u64, ce: u64, be: u64, x: u64) -> u64 {
    let best = T0_U64_MAX;
    let t = cs;
    if be > MAX_TOK - 1 || cs == 0 {
        fail_at(1, 0);
    }
    while t < be fuel MAX_TOK {
        let v = 0;
        let has = 0;
        if t == 0 {
            fail_at(1, 0);
        }
        let cmp = t < ce || (t > ce && t - ce == 1) || sf_isp(t - 1, P_LT) || sf_isp(t - 1, P_LE) || sf_isp(t - 1, P_GT) || sf_isp(t - 1, P_GE) || sf_isp(t + 1, P_LT) || sf_isp(t + 1, P_LE) || sf_isp(t + 1, P_GT) || sf_isp(t + 1, P_GE) || ((sf_isp(t - 1, P_EQEQ) || sf_isp(t - 1, P_NE)) && t >= 2 && sf_tk(t - 2) == TK_IDENT && sf_tv(t - 2) == x) || ((sf_isp(t + 1, P_EQEQ) || sf_isp(t + 1, P_NE)) && sf_tk(t + 2) == TK_IDENT && sf_tv(t + 2) == x);
        if cmp == 0 {
            // not a threshold
        } else if sf_tk(t) == TK_NUM {
            v = sf_tv(t);
            has = 1;
        } else if sf_tk(t) == TK_IDENT && cn_def[sf_ts(t)] {
            v = cn_val[sf_ts(t)];
            has = 1;
        }
        if has {
            if v > 0 && v - 1 >= hi && v - 1 < best {
                best = v - 1;
            }
            if v >= hi && v < best {
                best = v;
            }
        }
        t = t + 1;
    }
    return best;
}

// The wrap bound C sf_wrap_ok last accepted.
var sf_wrap_c: u64;

// K when the body bs..be (a block) assigns the local x exactly twice: a
// top-level "x = x + K;" (K >= 1 a number or const) and, as the very next
// statement, "if x == C { x = 0; }" with no else, C a number or const that
// K divides; it declares no x. Else 0. Sets sf_wrap_c to C. A ring index
// that enters the loop at a multiple of K at most C - K then stays one at
// the head (a continue before the step leaves it as it was; one after the
// wrap sees it at most C - K): sf_lw_fix_d caps it at C - K, a bound
// intervals alone cannot find (they join 0 with K..C - 1).
fn sf_wrap_ok(x: u64, bs: u64, be: u64) -> u64 {
    if x >= SYM_CAP || be >= MAX_TOK || bs >= MAX_TOK || bs >= be {
        return 0;
    }
    if sf_loc[x] == 3 || sf_tt_ok == 0 || be >= t0_n_tok || !sf_isp(bs, P_LB) || sf_match(bs) != be {
        return 0;
    }
    let k = sf_ix_lb(SF_IX_ASG, x, bs);
    let ke = sf_ix_end(SF_IX_ASG, x);
    if k >= ke || k + 1 >= ke {
        return 0;
    }
    let t = sf_ix_at(SF_IX_ASG, k);
    if t == 0 || t >= MAX_TOK - 17 || t <= bs || t > be || be - t < 16 {
        return 0;
    }
    if sf_ix_at(SF_IX_ASG, k + 1) != t + 11 {
        return 0;
    }
    if k + 2 < ke && sf_ix_at(SF_IX_ASG, k + 2) <= be {
        return 0;
    }
    let dt = sf_bd[t];
    let db = sf_bd[bs];
    if dt <= db || dt - db != 1 || !(sf_isp(t - 1, P_SEMI) || sf_isp(t - 1, P_LB) || sf_isp(t - 1, P_RB)) {
        return 0;
    }
    if !sf_isp(t + 1, P_EQ) || sf_tk(t + 2) != TK_IDENT || sf_tv(t + 2) != x || !sf_isp(t + 3, P_PLUS) || !sf_isp(t + 5, P_SEMI) {
        return 0;
    }
    if !sf_iskw(t + 6, S_IF) || sf_tk(t + 7) != TK_IDENT || sf_tv(t + 7) != x || !sf_isp(t + 8, P_EQEQ) || !sf_isp(t + 10, P_LB) {
        return 0;
    }
    if sf_tk(t + 11) != TK_IDENT || sf_tv(t + 11) != x || !sf_isp(t + 12, P_EQ) || sf_tk(t + 13) != TK_NUM || sf_tv(t + 13) != 0 || !sf_isp(t + 14, P_SEMI) || !sf_isp(t + 15, P_RB) || sf_iskw(t + 16, S_ELSE) {
        return 0;
    }
    let kv = 0;
    if sf_tk(t + 4) == TK_NUM {
        kv = sf_tv(t + 4);
    } else if sf_tk(t + 4) == TK_IDENT && cn_def[sf_ts(t + 4)] {
        kv = cn_val[sf_ts(t + 4)];
    }
    let cv = 0;
    if sf_tk(t + 9) == TK_NUM {
        cv = sf_tv(t + 9);
    } else if sf_tk(t + 9) == TK_IDENT && cn_def[sf_ts(t + 9)] {
        cv = cn_val[sf_ts(t + 9)];
    }
    if kv == 0 || cv < kv || cv % kv != 0 {
        return 0;
    }
    sf_wrap_c = cv;
    return kv;
}

// The current state at a loop's end (or a continue) against its candidate
// invariant, join entries b..b+k: widen each bound it lies past (a low
// bound to 0, a high one by sf_lw_up over the loop's tokens cs..be)
// and return 1 if any moved.
fn sf_lw_move(b: u64, k: u64, cs: u64, ce: u64, be: u64) -> u64 {
    let moved = 0;
    let i = b;
    let ie = sf_ijend(b, k);
    while i < ie fuel SF_IJ {
        let x = sf_ijx[i];
        if x != 0 && sf_ijany[i] != 0 {
            let lo = 0;
            let hi = T0_U64_MAX;
            if sf_loc[x] != 0 {
                lo = sf_vlo[x];
                hi = sf_vhi[x];
            }
            if lo <= hi {
                if lo < sf_ijlo[i] {
                    moved = 1;
                    sf_ijlo[i] = 0;
                }
                let c = sf_ijcap[i];
                if hi > sf_ijhi[i] && c == SF_NONE {
                    moved = 1;
                    sf_ijhi[i] = sf_lw_up(hi, cs, ce, be, x);
                } else if hi > sf_ijhi[i] && sf_ijhi[i] < c {
                    moved = 1;
                    sf_ijhi[i] = sf_min(sf_lw_up(hi, cs, ce, be, x), c);
                }
            }
        }
        i = i + 1;
    }
    return moved;
}

// The loop invariant of the locals a while body assigns (join entries
// b..b+k, holding their intervals on entry): walk the condition and the
// body quietly from the candidate, widen each bound that the body's end
// moves past (a low bound to 0, a high one by sf_lw_up), until the end
// lies inside the candidate (1) or the passes or the function's budget
// (SF_LW_BUDGET tokens, which keeps deep nests linear) run out (0, no
// facts). Each continue of the loop's own body is an end too (sf_lck); a
// break leaves the loop and adds nothing to the head. Walks already quiet
// (a @rec cycle's re-walks, infer's) keep the havoc alone.
fn sf_lw_fix(st: u64, cs: u64, ce: u64, bs: u64, be: u64, b: u64, k: u64, fv: u64) -> u64 {
    return sf_lw_fix_d(ASM_MAX_DEPTH, st, cs, ce, bs, be, b, k, fv);
}

// sf_lw_fix with a depth budget dep, which the call-depth trap bounds anyway.
@rec(ASM_MAX_DEPTH) fn sf_lw_fix_d(dep: u64, st: u64, cs: u64, ce: u64, bs: u64, be: u64, b: u64, k: u64, fv: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    // Fuel caps: a local the body steps up only by one top-level
    // "x = x + K;" passes the head at most fv + 1 times, so it stays at
    // most its entry high + K * fv there, wherever the walk would widen it;
    // one the body only steps up, by steps that may not run, sums their K
    // (sf_gain_ok).
    if bs == 0 || be >= MAX_TOK {
        fail_at(1, 0);
    }
    let ci = b;
    let cie = sf_ijend(b, k);
    while ci < cie fuel SF_IJ {
        sf_ijcap[ci] = SF_NONE;
        let cx = sf_ijx[ci];
        if cx != 0 {
            let kk = sf_inc_ok(cx, bs, be, 0);
            if kk == 0 {
                kk = sf_gain_ok(cx, bs, be);
            }
            let eh = sf_ijhi[ci];
            if kk != 0 && fv <= (T0_U64_MAX - eh) / kk {
                if fv > T0_U64_MAX / kk {
                    fail_at(1, 0);
                }
                let kf = fv * kk;
                if kf > T0_U64_MAX - eh {
                    fail_at(1, 0);
                }
                sf_ijcap[ci] = eh + kf;
            }
            // Wrap caps: a ring index stepped by K from a multiple of K
            // (its entry interval one value) stays at most C - K
            // (sf_wrap_ok).
            if kk == 0 {
                let wk = sf_wrap_ok(cx, bs, be);
                let wc = sf_wrap_c;
                if wk != 0 && wc >= wk && sf_ijlo[ci] == eh && eh % wk == 0 && eh <= wc - wk {
                    sf_ijcap[ci] = wc - wk;
                }
            }
        }
        ci = ci + 1;
    }
    let pass = 0;
    while pass < SF_LW_PASSES fuel SF_LW_PASSES {
        if be < cs {
            fail_at(1, 0);
        }
        let blen = be - cs;
        let lwb = sf_lwb;
        if blen > lwb {
            return 0;
        }
        sf_lwb = lwb - blen;
        let t0 = tp;
        let m = sf_nlg;
        let rm = sf_nrl;
        let lx = sf_lastx;
        let ec = sf_ecost;
        let ijn = sf_ijn;
        let npm = sf_npm;
        let q = 0;
        while q < npm fuel SF_PM {
            sf_lwpm[q] = sf_pm[sf_pms[q]];
            q = q + 1;
        }
        sf_quiet = 1;
        sf_havoc(st, sf_cadd(be, 1));
        sf_gh_span(cs, be);
        sf_ij_put(b, k);
        tp = cs;
        sf_ecost = 0;
        sf_val(sf_expr(1));
        sf_assume(cs, ce, 1);
        tp = bs;
        let ob = sf_lcb;
        let ok = sf_lck;
        let ocs = sf_lccs;
        let oce = sf_lcce;
        let obe = sf_lcbe;
        let omv = sf_lcmv;
        sf_lcb = b;
        sf_lck = k;
        sf_lccs = cs;
        sf_lcce = ce;
        sf_lcbe = be;
        sf_lcmv = 0;
        sf_block_d(dep - 1);
        let moved = sf_lcmv;
        if sf_lastx == 0 && sf_lw_move(b, k, cs, ce, be) != 0 {
            moved = 1;
        }
        sf_lcb = ob;
        sf_lck = ok;
        sf_lccs = ocs;
        sf_lcce = oce;
        sf_lcbe = obe;
        sf_lcmv = omv;
        let fnl = sf_nlg;
        sf_undo(m);
        sf_nrl = rm;
        // Nothing this pass learned at the body's versions outlives it.
        sf_rebase(m, fnl);
        sf_lastx = lx;
        sf_ecost = ec;
        sf_ijn = ijn;
        q = 0;
        while q < npm fuel SF_PM {
            sf_pm[sf_pms[q]] = sf_lwpm[q];
            q = q + 1;
        }
        tp = t0;
        sf_quiet = 0;
        if moved == 0 {
            return 1;
        }
        pass = pass + 1;
    }
    return 0;
}

// After "while": cond "fuel" (number | const) block.
fn sf_while() -> u64 {
    return sf_while_d(ASM_MAX_DEPTH);
}

// sf_while with a depth budget dep, which the call-depth trap bounds anyway.
@rec(ASM_MAX_DEPTH) fn sf_while_d(dep: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    t0_deep();
    let tp0 = tp;
    if tp0 == 0 {
        fail_at(1, 0);
    }
    let st = tp0 - 1;
    if st >= MAX_TOK {
        fail_at(1, 0);
    }
    let line = tok_line[st];
    let cs = tp;
    let ce = sf_find_kw(tp, S_FUEL);
    if ce >= MAX_TOK - 1 {
        fail_at(1, 0);
    }
    let fv = tok_val[ce + 1];
    if tok_kind[ce + 1] == TK_IDENT {
        if fv >= SYM_CAP {
            fail_at(1, 0);
        }
        fv = cn_val[fv];
    }
    let bs = ce + 2;
    let be = sf_match(bs);
    // A C-string loop (region.tl rg_cs_loop) entered with its cursor i at
    // most the string's 0 (i is 0, or already a cursor): at every arrival
    // at the head i <= z still (induction: the guard gives p[i] != 0, so
    // i < z in the body, where only the step moves i, by one, after which
    // i <= z), and the loop runs at most z - i < K times.
    let csp = SF_NONE;
    let csx = SF_NONE;
    let csk = SF_NONE;
    if rg_cs_loop(cs, ce, bs, be) {
        let p = rg_csq;
        let x = rg_csix;
        if x >= SYM_CAP || p >= SYM_CAP {
            fail_at(1, 0);
        }
        if sf_vhi[x] == 0 || rg_cs_has(x, p) {
            csp = p;
            csx = x;
            csk = rg_fl[p];
        }
    }
    // Each condition local's lower bound on entry, before the havoc
    // forgets it (sf_iters: a local the body only steps up keeps it).
    // Entries past the stack's room stay unrecorded (lower bound 0).
    let wb = sf_wlon;
    if wb > SF_WLS {
        fail_at(1, 0);
    }
    let q = cs;
    let wd = 0;
    while q < ce && wd < SF_WLO && wd < SF_WLS - wb fuel SF_WLO {
        let wi = wb + wd;
        if wi >= SF_WLS {
            fail_at(1, 0);
        }
        sf_wlo[wi] = 0;
        if sf_tk(q) == TK_IDENT && sf_loc[sf_ts(q)] != 0 {
            sf_wlo[wi] = sf_vlo[sf_ts(q)];
        }
        q = q + 1;
        wd = wd + 1;
    }
    let wn = wd;
    sf_wlon = wb + wn;
    // A continue in this body is this loop's, not an outer loop's.
    let olck = sf_lck;
    sf_lck = 0;
    let obkb = sf_bkb;
    let obkk = sf_bkk;
    sf_bkk = 0;
    let b = sf_ijn;
    let kj = 0;
    if sf_quiet == 0 {
        kj = sf_ij_push(st, be + 1);
        sf_ij_take(b, kj);
        if kj != 0 && sf_lw_fix_d(dep - 1, st, cs, ce, bs, be, b, kj, fv) == 0 {
            kj = 0;
        }
    }
    // The locals the body assigns, and their intervals on entry.
    let w0 = sf_nwx;
    let t = sf_nxt(bs);
    let tq = 0;
    while t < be && tq < MAX_TOK fuel MAX_TOK {
        tq = tq + 1;
        if t == 0 {
            fail_at(1, 0);
        }
        if sf_tk(t) == TK_IDENT && (sf_loc[sf_ts(t)] == 1 || sf_loc[sf_ts(t)] == 4) && sf_isp(t + 1, P_EQ) && !sf_isp(t - 1, P_DOT) && !sf_iskw(t - 1, S_LET) && sf_nwx < SF_WX {
            let x = sf_ts(t);
            sf_wxs[sf_nwx] = x;
            sf_wxlo[sf_nwx] = sf_vlo[x];
            sf_wxhi[sf_nwx] = sf_vhi[x];
            sf_nwx = sf_nwx + 1;
        }
        t = sf_nxt(t + 1);
    }
    sf_havoc(st, be + 1);
    sf_gh_span(cs, be);
    if sf_nwx > w0 && sf_invd < SF_INVD && sf_csub(be, bs) < SF_INVT && sf_has_kw(bs, be, S_CONTINUE) == 0 {
        // One quiet walk of the body from any state gives an interval each
        // assigned local has after any iteration; with its entry interval
        // that is an invariant at the loop's head.
        let q = sf_quiet;
        let ec = sf_ecost;
        let m0 = sf_nlg;
        let rm0 = sf_nrl;
        sf_quiet = 1;
        sf_val(sf_expr(1));
        tp = bs;
        sf_assume(cs, ce, 1);
        sf_invd = sf_invd + 1;
        sf_block_d(dep - 1);
        let c_invd = sf_invd;
        if c_invd == 0 {
            fail_at(1, 0);
        }
        sf_invd = c_invd - 1;
        let lx = sf_lastx;
        let k = w0;
        while k < sf_nwx fuel SF_WX {
            let x = sf_wxs[k];
            if lx == 0 {
                sf_wxlo[k] = sf_min(sf_wxlo[k], sf_vlo[x]);
                sf_wxhi[k] = sf_max(sf_wxhi[k], sf_vhi[x]);
            }
            k = k + 1;
        }
        let qnl = sf_nlg;
        sf_undo(m0);
        sf_nrl = rm0;
        sf_rebase(m0, qnl);
        sf_quiet = q;
        sf_ecost = ec;
        tp = cs;
        k = w0;
        while k < sf_nwx fuel SF_WX {
            let x = sf_wxs[k];
            if sf_wxlo[k] <= sf_wxhi[k] {
                sf_set(x, sf_loc[x], sf_wxlo[k], sf_wxhi[k]);
                let c_ver = sf_ver[x];
                if c_ver >= T0_U64_MAX {
                    fail_at(1, 0);
                }
                sf_ver[x] = c_ver + 1;
            }
            k = k + 1;
        }
        sf_gh_span(cs, be);
    }
    sf_nwx = w0;
    sf_ij_put(b, kj);
    sf_ijn = b;
    if csx != SF_NONE {
        rg_cs_add(csx, csp);
    }
    // The locals the body assigns, for the join of its breaks' states.
    let kb = 0;
    if sf_has_kw(bs, be, S_BREAK) {
        kb = sf_ij_push(bs, be);
    }
    let m = sf_nlg;
    let rm = sf_nrl;
    sf_ecost = 0;
    sf_val(sf_expr(1));
    let cc = sf_sadd(sf_unit, sf_ecost);
    want_kw(S_FUEL);
    let c_tp = tp;
    if c_tp >= T0_U64_MAX {
        fail_at(1, 0);
    }
    tp = c_tp + 1;
    let it = sf_iters(cs, ce, bs, be, wb, wn);
    if csx != SF_NONE {
        it = sf_min(it, csk);
    }
    sf_wlon = wb;
    sf_sitek(it <= fv, line, 14);
    // Proven on every real walk (the loop runs at most fv times): gen.tl
    // gen_while leaves out its fuel counter (sf_pvs at the "fuel").
    sf_opt = ce;
    sf_pv_note(it <= fv, 0);
    let n = sf_min(fv, it);
    tn_loop(cs, ce, bs, n, line);
    // the loop's trip bound for @insns (tl0c/cost.tl), from real walks
    if sf_quiet == 0 && sf_infer == 0 && sf_kmode == 0 {
        ic_trip_note(cs, sf_min(n, ic_itn), it != SF_NONE || ic_itn != SF_NONE);
        ic_lin_fbuse(cs, sf_min(n, ic_itn));
        ic_lin_trip(cs);
    }
    sf_assume(cs, ce, 1);
    sf_bkb = b;
    sf_bkk = kb;
    let cb = sf_block_d(dep - 1);
    sf_bkk = 0;
    sf_loop_reads(cs, be);
    let bnl = sf_nlg;
    sf_undo(m);
    sf_nrl = rm;
    // The way out of the loop (no iteration, or the condition failing at
    // the head) holds the head's state: each symbol the body moved gets a
    // fresh version, so nothing the body learned at its own versions (a
    // when-clause it opened, a copy, an exact change) reaches it.
    sf_rebase(m, bnl);
    sf_gh_span(cs, be);
    if sf_has_kw(bs, be, S_BREAK) == 0 {
        sf_assume(cs, ce, 0);
    } else {
        // A break leaves with the body's state at that point, which the
        // head's invariant need not cover. Only what the body assigns before
        // its last break can differ from the head's state there: a later
        // assignment runs after every break of its iteration, so the head
        // sees it again before the next break. A break in an inner loop
        // only widens the span. Each local the body assigns is then in the
        // join of its intervals at the breaks and at the head when the
        // condition fails.
        if kb != 0 {
            let m2 = sf_nlg;
            let rm2 = sf_nrl;
            sf_assume(cs, ce, 0);
            sf_ij_take(b, kb);
            sf_undo(m2);
            sf_nrl = rm2;
        }
        let lb = bs;
        if sf_tt_ok != 0 && be <= t0_n_tok {
            // The last break before be (SF_IX_ALL).
            let k0 = sf_ix_lb(SF_IX_ALL, S_BREAK, bs);
            let k1 = sf_ix_lb(SF_IX_ALL, S_BREAK, be);
            if k1 > k0 {
                lb = sf_ix_at(SF_IX_ALL, k1 - 1);
            }
        } else {
            let t2 = bs;
            while t2 < be fuel MAX_TOK {
                if sf_iskw(t2, S_BREAK) {
                    lb = t2;
                }
                t2 = t2 + 1;
            }
        }
        sf_havoc(bs, lb);
        sf_ij_put(b, kb);
    }
    sf_ijn = b;
    sf_lck = olck;
    sf_bkb = obkb;
    sf_bkk = obkk;
    return sf_sadd(sf_smul(sf_sadd(n, 1), cc), sf_smul(n, cb));
}

// ---- functions ----

// Walk function i's body: its worst-case steps (with the sf_quiet,
// sf_inscc and sf_kmode modes as set).
fn sf_walk(i: u64) -> u64 {
    if i >= MAX_FN {
        fail_at(1, 0);
    }
    let s = fl_sym[i];
    let line = sf_tl(fl_tok[i]);
    sf_cur = i;
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    sf_ctot = (sf_attr[s] & SF_A_TOTAL) != 0;
    sf_crec = 0;
    sf_nlg = 0;
    sf_ijn = 0;
    sf_lwb = SF_LW_BUDGET;
    sf_nrl = 0;
    sf_npm = 0;
    sf_ngl = 0;
    sf_npv = 0;
    sf_p0 = SF_NONE;
    sf_unit = 1;
    if sf_kmode {
        sf_unit = 0;
    }
    tp = fl_tok[i];
    rg_begin(i);
    want_p(P_LP);
    let pk = 0;
    let steps = 0;
    while steps < MAX_TOK && eat_p(P_RP) == 0 fuel MAX_TOK {
        steps = steps + 1;
        let p = p_ident();
        if sf_p0 == SF_NONE {
            sf_p0 = p;
        }
        want_p(P_COLON);
        let pt = tp;
        sf_skip_ty();
        // Any u64, or what every caller passes (tl0c/infer.tl), met with
        // a u8's 255 and a priv function's caller ranges (sf_param_ranges).
        in_param(i, pk, p);
        if p >= SYM_CAP {
            fail_at(1, 0);
        }
        let plo = sf_vlo[p];
        let phi = sf_vhi[p];
        if pt < T0_U64_MAX && tp == pt + 1 && sf_tk(pt) == TK_IDENT && sf_tv(pt) == S_U8 {
            phi = sf_min(phi, 255);
            plo = sf_min(plo, phi);
        }
        if i >= SF_FN {
            fail_at(1, 0);
        }
        if sf_pok[i] && pk < SF_PK && i < SF_PKN / SF_PK && sf_plo[i * SF_PK + pk] <= phi {
            plo = sf_max(plo, sf_plo[i * SF_PK + pk]);
            phi = sf_max(plo, sf_min(phi, sf_phi[i * SF_PK + pk]));
        }
        sf_bind(p, plo, phi);
        rg_param(i, p, pk);
        if pk >= T0_U64_MAX {
            fail_at(1, 0);
        }
        pk = pk + 1;
        if eat_p(P_COMMA) == 0 {
            want_p(P_RP);
            break;
        }
    }
    sf_crlo = T0_U64_MAX;
    sf_crhi = 0;
    sf_cret8 = 0;
    if eat_p(P_ARROW) {
        sf_cret8 = sf_tk(tp) == TK_IDENT && sf_tv(tp) == S_U8;
        sf_skip_ty();
    }
    let bs = tp;
    rg_spans(i, s, line);
    rg_spans0(i, s, line);
    rg_cstrs(i, s, line);
    let bs = tp;
    if sf_pret[s] != 0 {
        // @pre holds on entry (each caller proves it, or counts the site).
        let ps = sf_pret[s];
        let pe = sf_match(sf_csub(ps, 1));
        if sf_pre_ok(ps, pe) == 0 {
            sf_viol(60, line);
        }
        sf_assume(ps, pe, 1);
    }
    // refined parameters (tl0c/modes.tl) hold on entry
    sf_md_refine(i, s);
    // each size's bound on entry, for @insns (tl0c/cost.tl ic_lin_fbuse)
    ic_lin_entry(i);
    let cm = sf_nlg;
    cy_reset();
    sf_cy_keep(cm);
    es_enter(i, s);
    if (sf_attr[s] & SF_A_REC) != 0 && sf_p0 == SF_NONE {
        sf_viol(69, line);
    }
    sf_cretr = 0;
    sf_dead = 0;
    let c = sf_sadd(sf_unit, sf_block());
    let bdv = sf_dvx;
    if sf_cretr != 0 {
        // A return is reachable: the body's end leaving is not enough.
        bdv = 0;
    }
    let be = tp;
    if (sf_attr[s] & SF_A_REC) != 0 {
        sf_rec_p0_fixed(bs, be);
    }
    if sf_lastx == 0 {
        // Falling off the end.
        sf_crlo = 0;
        sf_crhi = T0_U64_MAX;
        if bdv == 0 {
            rg_rnone(line);
            es_ret(sf_tl(sf_csub(be, 1)), 0, T0_U64_MAX, SF_NONE);
        }
    }
    if bdv > 255 {
        fail_at(1, 0);
    }
    sf_noret[i] = bdv;
    sf_rtlo[i] = sf_crlo;
    sf_rthi[i] = sf_crhi;
    sf_rtok[i] = 1;
    if sf_crlo > sf_crhi {
        // No return reached: no value.
        sf_rtlo[i] = 0;
        sf_rthi[i] = 0;
    }
    rg_end(i);
    let bdv = sf_dvx;
    if sf_cretr != 0 {
        bdv = 0;
    }
    let be = tp;
    if sf_lastx == 0 {
        // Falling off the end.
        sf_crlo = 0;
        sf_crhi = T0_U64_MAX;
    }
    if i >= SF_FN {
        fail_at(1, 0);
    }
    if bdv > 255 {
        fail_at(1, 0);
    }
    sf_noret[i] = bdv;
    sf_rtlo[i] = sf_crlo;
    sf_rthi[i] = sf_crhi;
    sf_rtok[i] = 1;
    if sf_crlo > sf_crhi {
        // No return reached: no value.
        sf_rtlo[i] = 0;
        sf_rthi[i] = 0;
    }
    let k = 0;
    while k < sf_npm fuel SF_PM {
        let x = sf_pms[k];
        if x >= SYM_CAP {
            fail_at(1, 0);
        }
        if sf_pm[x] != 0 {
            sf_pm_viol(sf_pm[x]);
            sf_pm[x] = 0;
        }
        k = k + 1;
    }
    sf_undo(0);
    return c;
}

// The line of function i's (fl_*) name token.
@total fn sf_fn_line(i: u64) -> u64 {
    if i >= MAX_FN {
        fail_at(1, 0);
    }
    let t = fl_tok[i];
    if t >= MAX_TOK {
        fail_at(1, 0);
    }
    return tok_line[t];
}

@total fn sf_bound_check(i: u64) -> u64 {
    if i >= MAX_FN {
        fail_at(1, 0);
    }
    let s = fl_sym[i];
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    if (sf_attr[s] & SF_A_BOUND) != 0 {
        if i >= SF_FN {
            fail_at(1, 0);
        }
        if sf_rec[i] {
            sf_viol(63, sf_fn_line(i));
        } else if sf_cost[i] > sf_bnd[s] {
            if i >= MAX_FN {
                fail_at(1, 0);
            }
            sf_viol(62, sf_fn_line(i));
        }
    }
    return 0;
}

fn sf_func(i: u64) -> u64 {
    in_begin(i);
    let c = sf_walk(i);
    if sf_crec {
        c = SF_INF;
    }
    if i >= SF_FN {
        fail_at(1, 0);
    }
    sf_rec[i] = sf_crec;
    sf_cost[i] = c;
    sf_done[i] = 1;
    if sf_cyc[i] == 0 {
        sf_bound_check(i);
    }
    in_done(i);
    return 0;
}

// The last member of a call cycle was walked. When every member is
// @rec(N_m) (and the calls around it passed depth - 1, else 69 was
// reported), the cycle runs at most N + 1 activations deep, N the largest
// N_m: re-walk each member for its own steps B (calls around the cycle
// cost 1) and its fan-out K (calls around the cycle on the worst path),
// and every member costs B (1 + K + ... + K^N) with the largest B and K.
fn sf_rec_scc(id: u64) -> u64 {
    let nbad = sf_nv;
    let ok = 1;
    let any = 0;
    let n = 0;
    let i = 0;
    while i < n_fl fuel SF_FN {
        if sf_scc[i] == id {
            let s = fl_sym[i];
            if s >= SYM_CAP {
                fail_at(1, 0);
            }
            if (sf_attr[s] & SF_A_REC) == 0 {
                ok = 0;
            } else {
                any = 1;
            }
            n = sf_max(n, sf_rbnd[s]);
        }
        i = i + 1;
    }
    if any && ok == 0 {
        // A cycle with some @rec members needs it on all of them: 69 at
        // each member without it.
        i = 0;
        while i < n_fl fuel SF_FN {
            if sf_scc[i] == id && (sf_attr[sf_fs(i)] & SF_A_REC) == 0 {
                sf_viol(69, sf_tl(fl_tok[i]));
            }
            i = i + 1;
        }
    }
    // Every member is @rec and passes depth - 1 around the cycle (else 69):
    // the depth is proven, whatever the cost below comes to.
    let dok = ok;
    let b = 0;
    let k = 0;
    if ok {
        sf_quiet = 1;
        sf_inscc = id;
        i = 0;
        while i < n_fl fuel SF_FN {
            if sf_scc[i] == id {
                let c = sf_walk(i);
                if sf_crec {
                    ok = 0;
                }
                b = sf_max(b, c);
                sf_kmode = 1;
                k = sf_max(k, sf_walk(i));
                sf_kmode = 0;
            }
            i = i + 1;
        }
        sf_quiet = 0;
        sf_inscc = 0;
    }
    let tot = SF_INF;
    if ok && k <= 1 {
        // 1 + K + ... + K^N is 1 or N + 1.
        tot = b;
        if k == 1 {
            tot = sf_smul(b, sf_add64(n, 1));
        }
    } else if ok {
        tot = 0;
        let term = b;
        let d = 0;
        while d <= n && d < 1048577 && tot < SF_INF fuel 1048577 {
            tot = sf_sadd(tot, term);
            term = sf_smul(term, k);
            if term == 0 {
                break;
            }
            if d >= T0_U64_MAX {
                fail_at(1, 0);
            }
            d = d + 1;
        }
        if d > n || term == 0 {
            // done
        } else {
            tot = SF_INF;
        }
    }
    i = 0;
    while i < n_fl fuel SF_FN {
        if sf_scc[i] == id {
            if dok {
                // The depth guard is proven. A cost that is unbounded (an
                // unbounded recursion it calls) or saturates (a fuel loop
                // around the cycle) stays recursive and fails a @bound
                // (62, 63), not the guard.
                sf_recok[i] = 1;
            }
            if ok && tot < SF_INF {
                sf_rec[i] = 0;
            }
            sf_cost[i] = tot;
            sf_bound_check(i);
        }
        i = i + 1;
    }
    return nbad;
}

// Kosaraju: the reversed graph, then a DFS over it in reverse postorder.
fn sf_sccs() -> u64 {
    let ne = sf_ne;
    let nf = n_fl;
    if nf > SF_FN {
        fail_at(1, 0);
    }
    let e = 0;
    while e < ne fuel SF_MAXE {
        let y = sf_edge[e];
        if y >= SF_FN {
            fail_at(1, 0);
        }
        let c = sf_rn[y];
        if c >= SF_MAXE {
            fail_at(1, 0);
        }
        sf_rn[y] = c + 1;
        e = e + 1;
    }
    let acc = 0;
    let i = 0;
    while i < nf fuel SF_FN {
        sf_rf[i] = acc;
        let c = sf_rn[i];
        if c > SF_MAXE || acc > SF_MAXE - c {
            fail_at(1, 0);
        }
        acc = acc + c;
        sf_rn[i] = 0;
        i = i + 1;
    }
    let x = 0;
    while x < nf fuel SF_FN {
        let eb = sf_ef[x];
        let en = sf_en[x];
        if eb > SF_MAXE || en > SF_MAXE - eb {
            fail_at(1, 0);
        }
        let ee = eb + en;
        if ee > SF_MAXE {
            fail_at(1, 0);
        }
        e = eb;
        while e < ee fuel SF_MAXE {
            let y = sf_edge[e];
            if y >= SF_FN {
                fail_at(1, 0);
            }
            let p = sf_rf[y];
            let c = sf_rn[y];
            if p >= SF_MAXE || c >= SF_MAXE - p {
                fail_at(1, 0);
            }
            let q = p + c;
            if q >= SF_MAXE {
                fail_at(1, 0);
            }
            sf_redge[q] = x;
            sf_rn[y] = c + 1;
            if y == x {
                sf_cyc[x] = 1;
            }
            e = e + 1;
        }
        x = x + 1;
    }
    let k = sf_nord;
    while k > 0 fuel SF_FN {
        k = k - 1;
        let r = sf_ord[k];
        if r >= SF_FN {
            fail_at(1, 0);
        }
        if sf_scc[r] == 0 {
            if sf_nscc == SF_FN {
                fail_at(1, 0);
            }
            sf_nscc = sf_nscc + 1;
            let id = sf_nscc;
            sf_scc[r] = id;
            sf_stk[0] = r;
            let sp = 1;
            let it = 0;
            while sp > 0 && it < SF_FN fuel SF_FN {
                it = it + 1;
                sp = sp - 1;
                if sp >= SF_FN {
                    fail_at(1, 0);
                }
                let v = sf_stk[sp];
                let cn = sf_sccn[id - 1];
                if cn >= SF_FN {
                    fail_at(1, 0);
                }
                sf_sccn[id - 1] = cn + 1;
                if v >= SF_FN {
                    fail_at(1, 0);
                }
                let eb = sf_rf[v];
                let en = sf_rn[v];
                if eb > SF_MAXE || en > SF_MAXE - eb {
                    fail_at(1, 0);
                }
                let ee = eb + en;
                if ee > SF_MAXE {
                    fail_at(1, 0);
                }
                e = eb;
                while e < ee fuel SF_MAXE {
                    let w = sf_redge[e];
                    if w >= SF_FN {
                        fail_at(1, 0);
                    }
                    if sf_scc[w] == 0 {
                        sf_scc[w] = id;
                        if sp >= SF_FN {
                            fail_at(1, 0);
                        }
                        sf_stk[sp] = w;
                        sp = sp + 1;
                    }
                    e = e + 1;
                }
            }
            if sp > 0 {
                fail_at(1, 0);
            }
        }
    }
    i = 0;
    while i < nf fuel SF_FN {
        let s = sf_scc[i];
        if s == 0 || s > SF_FN {
            fail_at(1, 0);
        }
        let id = s - 1;
        if sf_sccn[id] > 1 {
            sf_cyc[i] = 1;
        }
        sf_sccl[id] = sf_sccn[id];
        i = i + 1;
    }
    return 0;
}

// The checks, after pass 2 (tl0c_main and tl0c_check0).
fn sf_check() -> u64 {
    sf_tt_build();
    sf_default_checks();
    sf_graph();
    sf_mods();
    // Pure results (tl0c/pure.tl) before sf_func reads them (95), and the
    // slot regions (tl0c/own.tl).
    pu_compute();
    ow_check();
    rg_scan_addr();
    rg_gspans();
    rg_cs_scan();
    ef_check();
    af_check();
    es_check();
    sp_check();
    cy_check();
    sf_halt_decls();
    sf_once_reach();
    sf_once_assigns();
    sf_dfs();
    sf_sccs();
    sf_infer_ranges();
    sf_param_ranges();
    // Size taint's summaries (tl0c/taint.tl), which the walks' sinks read.
    tn_prep();
    // Callers first: each parameter's join over its calls (tl0c/infer.tl).
    in_prepass();
    let k = 0;
    while k < sf_nord fuel SF_FN {
        let x = sf_ord[k];
        sf_func(x);
        if x >= SF_FN {
            fail_at(1, 0);
        }
        if sf_cyc[x] {
            let sc = sf_scc[x];
            if sc == 0 {
                fail_at(1, 0);
            }
            let id = sc - 1;
            if id >= SF_FN {
                fail_at(1, 0);
            }
            let c_sccl = sf_sccl[id];
            if c_sccl == 0 {
                fail_at(1, 0);
            }
            sf_sccl[id] = c_sccl - 1;
            if sf_sccl[id] == 0 {
                sf_rec_scc(id + 1);
            }
        }
        k = k + 1;
    }
    rg_close();
    // Each function's depth guard is a trap site, proven unless it is on
    // a cycle without a proven @rec depth (its callers' depth is their own
    // guards' business); a @total function on such a cycle is 67.
    let i = 0;
    while i < n_fl fuel SF_FN {
        let c_ntr = sf_ntr[i];
        if c_ntr >= T0_U64_MAX {
            fail_at(1, 0);
        }
        sf_ntr[i] = c_ntr + 1;
        if sf_cyc[i] && sf_recok[i] == 0 {
            let c_nun = sf_nun[i];
            if c_nun >= T0_U64_MAX {
                fail_at(1, 0);
            }
            sf_nun[i] = c_nun + 1;
            if (sf_attr[sf_fs(i)] & SF_A_TOTAL) != 0 {
                sf_viol(67, sf_tl(fl_tok[i]));
            }
        }
        i = i + 1;
    }
    sf_reach();
    sf_guard_assigns();
    i = 0;
    while i < n_fl fuel SF_FN {
        let dal = sf_dal[i];
        if sf_rr[i] == 1 && dal != 0 {
            sf_viol(61, dal - 1);
        }
        i = i + 1;
    }
    sf_alloc_meter();
    // generations and stages (tl0c/gens.tl), before the units pass reads
    // which calls may reach an ender
    gn_check();
    // modes: locality, contention, uniqueness, zero_alloc, ghosts and
    // refinements (tl0c/modes.tl)
    md_check();
    sf_passes();
    return 0;
}

// Function i's (symbol s's) refined parameters: in their type's bounds on
// entry, as @pre's conjuncts are (every caller proved them, 198).
fn sf_md_refine(i: u64, s: u64) -> u64 {
    if md_fref[s] == 0 {
        return 0;
    }
    let np = md_params(i);
    let k = 0;
    while k < np && k < 256 fuel 256 {
        let h = md_ty_hi1(s, k);
        if h != 0 {
            let p = md_psym[k];
            sf_constrain(p, P_LE, h - 1, h - 1);
            let lo = md_ty_lo(s, k);
            sf_constrain(p, P_GE, lo, lo);
        }
        k = k + 1;
    }
    return 0;
}

// ---- roots: what @roots dispatchers call needs a bound ----

// Counts for check0's roots line: dispatchers, roots, roots with @bound,
// roots that are dispatchers, roots with neither (78), and of those the
// ones whose cost is finite (a bound could be written today).
var sf_nrd: u64;
var sf_nrt: u64;
var sf_nrb: u64;
var sf_nrn: u64;
var sf_nru: u64;
var sf_nrf: u64;

// Marks every function a @roots dispatcher calls directly (sf_rmk: the
// strictest such dispatcher's mode), then 78 for each root that has neither
// @bound nor @roots: always in check0, in build0 when a strict dispatcher
// calls it.
fn sf_roots() -> u64 {
    let i = 0;
    while i < n_fl fuel SF_FN {
        let m = sf_root[sf_fs(i)];
        if m != 0 {
            let c_nrd = sf_nrd;
            if c_nrd >= T0_U64_MAX {
                fail_at(1, 0);
            }
            sf_nrd = c_nrd + 1;
            let e = sf_ef[i];
            let e_end = sf_eend(i);
            while e < e_end fuel SF_MAXE {
                let y = sf_edge[e];
                if sf_rmk[y] == 0 || m < sf_rmk[y] {
                    sf_rmk[y] = m;
                }
                e = e + 1;
            }
        }
        i = i + 1;
    }
    i = 0;
    while i < n_fl fuel SF_FN {
        let s = fl_sym[i];
        if s >= SYM_CAP {
            fail_at(1, 0);
        }
        if sf_rmk[i] != 0 {
            let c_nrt = sf_nrt;
            if c_nrt >= T0_U64_MAX {
                fail_at(1, 0);
            }
            sf_nrt = c_nrt + 1;
            if (sf_attr[s] & SF_A_BOUND) != 0 {
                let c_nrb = sf_nrb;
                if c_nrb >= T0_U64_MAX {
                    fail_at(1, 0);
                }
                sf_nrb = c_nrb + 1;
            } else if sf_root[s] != 0 {
                let c_nrn = sf_nrn;
                if c_nrn >= T0_U64_MAX {
                    fail_at(1, 0);
                }
                sf_nrn = c_nrn + 1;
            } else {
                let c_nru = sf_nru;
                if c_nru >= T0_U64_MAX {
                    fail_at(1, 0);
                }
                sf_nru = c_nru + 1;
                if sf_cost[i] < SF_INF {
                    let c_nrf = sf_nrf;
                    if c_nrf >= T0_U64_MAX {
                        fail_at(1, 0);
                    }
                    sf_nrf = c_nrf + 1;
                }
                if sf_rmk[i] == 1 || sf_rep {
                    sf_viol(78, sf_tl(fl_tok[i]));
                }
            }
        }
        i = i + 1;
    }
    return 0;
}

@total fn sf_rputw(w: u64) -> u64 {
    let i = 0;
    let k = 0;
    while k < w && i < 96 fuel 96 {
        if sf_rtxt[i] == 0 {
            k = k + 1;
        }
        i = i + 1;
    }
    while i < 96 && sf_rtxt[i] != 0 fuel 96 {
        put(sf_rtxt[i]);
        i = i + 1;
    }
    return 0;
}

// check0's line after the summary, when the program has a dispatcher.
@total fn sf_roots_report() -> u64 {
    if sf_nrd == 0 {
        return 0;
    }
    sf_rputw(3);
    put_num(sf_nrd);
    sf_rputw(4);
    put_num(sf_nrt);
    sf_rputw(5);
    put_num(sf_nrb);
    sf_rputw(6);
    put_num(sf_nrn);
    sf_rputw(7);
    put_num(sf_nru);
    sf_rputw(8);
    put_num(sf_nrf);
    sf_putw(24);
    return 0;
}

// ---- inference (tlc check0): the functions the checker proves total
// without an attribute: every trap and raw site proven, not on an unproven
// cycle, and calling only such functions or @trusted ones (the greatest
// fixed point over the call graph).
var sf_inf: [u8; SF_FN];

fn sf_own_ok(i: u64) -> u64 {
    if sf_nun[i] != 0 || sf_nraw[i] != 0 {
        return 0;
    }
    if sf_cyc[i] && sf_recok[i] == 0 {
        return 0;
    }
    return 1;
}

fn sf_infer() -> u64 {
    let i = 0;
    while i < n_fl fuel SF_FN {
        sf_inf[i] = sf_own_ok(i);
        if (sf_attr[sf_fs(i)] & SF_A_TRUSTED) != 0 {
            sf_inf[i] = 2;
        } else if rg_nd[i] != 0 && rg_inc[i] == 0 && sf_is_checked(i) == 0 {
            // Sites proven by requirements no caller proves.
            sf_inf[i] = 0;
        }
        i = i + 1;
    }
    let ch = 1;
    let r = 0;
    while ch && r < SF_FN fuel SF_FN {
        ch = 0;
        i = 0;
        while i < n_fl fuel SF_FN {
            if sf_inf[i] == 1 {
                let k = 0;
                let kn = sf_en[i];
                if kn > SF_MAXE {
                    fail_at(1, 0);
                }
                let ef = sf_ef[i];
                if ef > SF_MAXE {
                    fail_at(1, 0);
                }
                while k < kn fuel SF_MAXE {
                    let ei = ef + k;
                    if ei >= SF_MAXE {
                        fail_at(1, 0);
                    }
                    let ej = sf_edge[ei];
                    if ej >= SF_FN {
                        fail_at(1, 0);
                    }
                    if sf_inf[ej] == 0 {
                        sf_inf[i] = 0;
                        ch = 1;
                        break;
                    }
                    k = k + 1;
                }
            }
            if sf_inf[i] != 1 {
                // A function with sites proven by requirements stays
                // inferred only while every caller is (so is checked once
                // marked): not this one.
                let k = 0;
                let kn = sf_en[i];
                if kn > SF_MAXE {
                    fail_at(1, 0);
                }
                let ef = sf_ef[i];
                if ef > SF_MAXE {
                    fail_at(1, 0);
                }
                while k < kn fuel SF_MAXE {
                    let ei = ef + k;
                    if ei >= SF_MAXE {
                        fail_at(1, 0);
                    }
                    let j = sf_edge[ei];
                    if j >= SF_FN {
                        fail_at(1, 0);
                    }
                    if sf_inf[j] == 1 && rg_nd[j] != 0 && sf_is_checked(j) == 0 {
                        sf_inf[j] = 0;
                        ch = 1;
                    }
                    k = k + 1;
                }
            }
            i = i + 1;
        }
        r = r + 1;
    }
    return 0;
}

// tlc check0: "infer NAME line L" for each function proven total that is
// not marked so (a @legacy file's), then "infer: N functions, L lines"
// when there is any.
var sf_inftx: [u8; 48] = "infer \0 line \0infer: \0 functions, \0 lines\n\0";

@total fn sf_infw(w: u64) -> u64 {
    let i = 0;
    let k = 0;
    while k < w && i < 48 fuel 48 {
        if sf_inftx[i] == 0 {
            k = k + 1;
        }
        i = i + 1;
    }
    while i < 48 && sf_inftx[i] != 0 fuel 48 {
        put(sf_inftx[i]);
        i = i + 1;
    }
    return 0;
}

fn sf_infer_report() -> u64 {
    sf_infer();
    let nf = 0;
    let nl = 0;
    let i = 0;
    while i < n_fl fuel SF_FN {
        if sf_inf[i] == 1 && (sf_attr[sf_fs(i)] & SF_A_TOTAL) == 0 {
            sf_infw(0);
            sf_put_name(fl_sym[i]);
            sf_infw(1);
            put_num(sf_tl(fl_tok[i]));
            put(10);
            if nf >= T0_U64_MAX {
                fail_at(1, 0);
            }
            nf = nf + 1;
            let ln1 = sf_tl(sf_be[i]);
            let ln0 = sf_tl(fl_tok[i]);
            if ln1 < ln0 || nl >= 0x4000000000000000 {
                fail_at(1, 0);
            }
            let dn = ln1 - ln0;
            if dn >= MAX_SRC {
                fail_at(1, 0);
            }
            nl = nl + dn + 1;
        }
        i = i + 1;
    }
    if nf != 0 {
        sf_infw(2);
        put_num(nf);
        sf_infw(3);
        put_num(nl);
        sf_infw(4);
    }
    flush();
    return 0;
}

// ---- the report (tlc check0) ----

var sf_htxt: [u8; 24] = " halts \0halt \0halts \0";

// " halts " (k 0), "halt " (k 1) or "halts " (k 2).
@total fn sf_put_htxt(k: u64) -> u64 {
    let i = 0;
    if k == 1 {
        i = 8;
    } else if k == 2 {
        i = 14;
    }
    while i < 24 && sf_htxt[i] != 0 fuel 24 {
        put(sf_htxt[i]);
        i = i + 1;
    }
    return 0;
}

@total fn sf_put_halts() -> u64 {
    return sf_put_htxt(0);
}

// check0's halt lines: "halt L" per site, then "halts N fns M" when any.
@total fn sf_halt_report() -> u64 {
    let n = 0;
    let f = 0;
    let i = 0;
    while i < n_fl && i < SF_FN fuel SF_FN {
        let c = sf_nhalt[i];
        if c != 0 {
            if n > T0_U64_MAX - c {
                fail_at(1, 0);
            }
            n = n + c;
            if f < SF_FN {
                f = f + 1;
            }
        }
        i = i + 1;
    }
    if n == 0 {
        return 0;
    }
    let u = 0;
    while u < sf_nhs && u < SF_HS fuel SF_HS {
        sf_put_htxt(1);
        put_num(sf_hsl[u]);
        put(10);
        u = u + 1;
    }
    sf_put_htxt(2);
    put_num(n);
    put(' ');
    put('f');
    put('n');
    put('s');
    put(' ');
    put_num(f);
    put(10);
    return 0;
}

@total fn sf_putw(w: u64) -> u64 {
    let i = 0;
    let k = 0;
    while k < w && i < 512 fuel 512 {
        if sf_txt[i] == 0 {
            k = k + 1;
        }
        i = i + 1;
    }
    while i < 512 && sf_txt[i] != 0 fuel 512 {
        put(sf_txt[i]);
        i = i + 1;
    }
    return 0;
}

@total fn sf_putn(w: u64, v: u64) -> u64 {
    sf_putw(w);
    put_num(v);
    return 0;
}

fn sf_put_name(s0: u64) -> u64 {
    let s = s0;
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    let so = sf_orig[s];
    if sym_len[s] == 0 && so != 0 {
        s = so - 1;
        if s >= SYM_CAP {
            fail_at(1, 0);
        }
    }
    if sym_len[s] == 0 {
        sf_putw(25);
        return 0;
    }
    let k = 0;
    let kl = sym_len[s];
    if kl > POOL_CAP {
        fail_at(1, 0);
    }
    let ss = sym_start[s];
    if ss > POOL_CAP || kl > POOL_CAP - ss {
        fail_at(1, 0);
    }
    while k < kl fuel POOL_CAP {
        let pi = ss + k;
        if pi >= POOL_CAP {
            fail_at(1, 0);
        }
        put(sym_pool[pi]);
        k = k + 1;
    }
    return 0;
}

fn sf_report() -> u64 {
    let nb = 0;
    let nrec = 0;
    let nunb = 0;
    let nba = 0;
    let nta = 0;
    let tr = 0;
    let un = 0;
    let rw = 0;
    let na = 0;
    let nrr = 0;
    let nar = 0;
    let i = 0;
    while i < n_fl fuel SF_FN {
        let s = fl_sym[i];
        if s >= SYM_CAP {
            fail_at(1, 0);
        }
        let a = sf_attr[s];
        sf_putw(0);
        sf_put_name(s);
        sf_putn(1, sf_tl(fl_tok[i]));
        sf_putw(2);
        if sf_cost[i] >= SF_INF {
            sf_putw(3);
        } else {
            put_num(sf_cost[i]);
            if nb >= T0_U64_MAX {
                fail_at(1, 0);
            }
            nb = nb + 1;
        }
        sf_putn(4, sf_ntr[i]);
        sf_putn(5, sf_nun[i]);
        sf_putn(6, sf_nraw[i]);
        if sf_nhalt[i] != 0 {
            sf_put_halts();
            put_num(sf_nhalt[i]);
        }
        if sf_cyc[i] {
            sf_putw(26);
            if nrec >= T0_U64_MAX {
                fail_at(1, 0);
            }
            nrec = nrec + 1;
        } else if sf_rec[i] {
            sf_putw(27);
            if nunb >= T0_U64_MAX {
                fail_at(1, 0);
            }
            nunb = nunb + 1;
        }
        if sf_dal[i] != 0 {
            sf_putw(7);
            if na >= T0_U64_MAX {
                fail_at(1, 0);
            }
            na = na + 1;
        }
        if sf_rr[i] {
            sf_putw(8);
            if nrr >= T0_U64_MAX {
                fail_at(1, 0);
            }
            nrr = nrr + 1;
            if sf_dal[i] != 0 && sf_rr[i] == 1 {
                if nar >= T0_U64_MAX {
                    fail_at(1, 0);
                }
                nar = nar + 1;
            }
        }
        if (a & SF_A_INIT) != 0 {
            sf_putw(9);
        }
        if (a & SF_A_RUN) != 0 && sf_runrep[s] != 0 {
            sf_zputw(10);
        } else if (a & SF_A_RUN) != 0 {
            sf_putw(10);
        }
        if (a & SF_A_BOUND) != 0 {
            sf_putw(11);
            put('=');
            put_num(sf_bnd[s]);
            if nba >= T0_U64_MAX {
                fail_at(1, 0);
            }
            nba = nba + 1;
        }
        if (a & SF_A_TOTAL) != 0 {
            sf_putw(12);
            if nta >= T0_U64_MAX {
                fail_at(1, 0);
            }
            nta = nta + 1;
        }
        if (a & SF_A_MUST) != 0 {
            sf_putw(13);
        }
        if (a & SF_A_REC) != 0 {
            sf_putn(29, sf_rbnd[s]);
        }
        if (a & SF_A_PRE) != 0 {
            sf_putw(30);
        }
        if (a & SF_A_TRUSTED) != 0 {
            sf_putw(31);
        }
        let rts = sf_root[s];
        if rts != 0 {
            sf_rputw(rts - 1);
        }
        if sf_rmk[i] != 0 {
            sf_rputw(2);
        }
        sf_putw(24);
        let a_tr = sf_ntr[i];
        let a_un = sf_nun[i];
        let a_rw = sf_nraw[i];
        if tr > T0_U64_MAX - a_tr {
            fail_at(1, 0);
        }
        tr = tr + a_tr;
        if un > T0_U64_MAX - a_un {
            fail_at(1, 0);
        }
        un = un + a_un;
        if rw > T0_U64_MAX - a_rw {
            fail_at(1, 0);
        }
        rw = rw + a_rw;
        i = i + 1;
    }
    let u = 0;
    while u < sf_nus fuel SF_US {
        sf_putn(32, sf_usl[u]);
        sf_putn(33, sf_usk[u]);
        sf_putw(24);
        u = u + 1;
    }
    let v = 0;
    while v < sf_nv && v < SF_VIO fuel SF_VIO {
        sf_putn(14, sf_vc[v]);
        sf_putn(1, sf_vl[v]);
        sf_putw(24);
        v = v + 1;
    }
    sf_alloc_report();
    sf_putn(15, n_fl);
    sf_putn(16, nb);
    sf_putn(17, nrec);
    sf_putn(28, nunb);
    sf_putn(18, nba);
    sf_putn(19, nta);
    sf_putn(4, tr);
    sf_putn(5, un);
    sf_putn(6, rw);
    sf_putn(20, na);
    sf_putn(21, nrr);
    sf_putn(22, nar);
    if ow_nr + ow_nf != 0 {
        sf_putn(36, ow_nck);
        sf_putn(37, ow_nun);
    }
    sf_putn(23, sf_nv);
    sf_putn(34, sf_ninf);
    sf_putn(35, sf_ndrop);
    sf_putw(24);
    // the static-allocation meter's line, when the run-phase reach still
    // allocates or a report reach exists
    if sf_nrr2 != 0 || sf_nlzf != 0 || sf_nwarm != 0 {
        sf_zputw(6);
        put_num(sf_nrr2);
        sf_zputw(7);
        put_num(sf_nrar);
        sf_zputw(8);
        put_num(sf_nlz);
        sf_zputw(9);
        put_num(sf_nlzf);
        sf_zputw(13);
        put_num(sf_nwarm);
        if sf_wpe != 0 {
            sf_zputw(14);
            put_num(sf_wpe - 1);
        }
        sf_putw(24);
    }
    sf_halt_report();
    ef_report();
    bg_report();
    dt_report();
    gn_report();
    md_report();
    tn_report();
    af_report();
    es_report();
    sp_report();
    sf_roots_report();
    cy_report();
    flush();
    return 0;
}

// tlc check0: tl0c_main's passes, then the report instead of the ELF;
// exit 1 when any check fails.
fn tl0c_check0() -> u64 {
    sf_rep = 1;
    read_all();
    asm_reset();
    lx_init();
    t0_lex();
    t0_enum();
    t0_scope();
    decls();
    en_post();
    // build0's order (tl0c/compile.tl): the checks, then the code they
    // shape, so @insns bounds (tl0c/cost.tl) are the build's
    sf_check();
    sf_pv_final();
    gen_program();
    ic_check();
    // the memory bound (tl0c/mem.tl): check0 only
    mm_check();
    sf_report();
    rg_report();
    sf_infer_report();
    // Units and sealed types (tl0c/units.tl; checked from sf_passes).
    un_report();
    ses_report();
    ic_report();
    if sf_nv != 0 {
        rt_fatal(1);
    }
    return 0;
}

// Whether the NUL-terminated argument at a is "check0".
@span(a, 8) fn sf_is_check0(a: u64) -> u64 {
    let i = 0;
    while i < 8 fuel 8 {
        if load8(a + i) != sf_cmd[i] {
            return 0;
        }
        if sf_cmd[i] == 0 {
            return 1;
        }
        i = i + 1;
    }
    return 0;
}
@halts("the compiler: a bad program or a full table stops it with its error code");
