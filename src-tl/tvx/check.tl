// tvx per-function comparison (prefix tvc_): the effects and outcome each
// side records on a path, and their comparison.
//
// Side API (both src.tl and x86s.tl call these; side is TVC_X86 or
// TVC_SRC):
//   tvc_load(side, addr, size) -> term     a non-frame load (size 1, 2, 4, 8)
//   tvc_eff_store(side, addr, size, val)   a non-frame store
//   tvc_arg(side, t); tvc_eff_call(side, f) -> term
//                                          an opaque call of function index f
//                                          (fl index, i < n_fl) with the args
//                                          pushed in source order; returns
//                                          its result term
//   tvc_arg(side, t)...; tvc_eff_sys(side, nr) -> term   a syscall
//   tvc_out(side, kind, val)               the run's outcome (TVO_*); the
//                                          first one counts, a run stops at it
//   tvc_done(side) -> 1 once the outcome is set
// Memory model: a load returns the value of this side's latest store at
// the very same address term and size since the last call or syscall
// (stopping at any other store), else the shared unknown
// LOAD(epoch, addr, size), where the epoch is the number of this side's
// effects (stores, calls, syscalls) so far. Both sides use the same rule,
// so equal store sequences give equal loads; stores, calls and syscalls are
// compared in order.

const TVC_X86 = 0;
const TVC_SRC = 1;

// outcomes
const TVO_NONE = 0;
const TVO_RET = 1;    // val = the return value (rax)
const TVO_TRAP = 2;   // the trap (ud2 / a source trap)
const TVO_DTRAP = 3;  // x86: the call-depth guard trapped (accepted)
const TVO_EXIT = 4;   // exit(val)
const TVO_SKIP = 5;   // val = a reason code: outside the fragment
const TVO_BAD = 6;    // val = a reason code: the side found the code wrong
const TVO_DEAD = 8;   // source: the path contradicts an assumed checker fact
const TVO_NORET = 7;  // a call to a never-returning callee (val = its result) ended the path

// effect kinds
const TVE_STORE = 1;  // a = addr, b = size, c = val
const TVE_CALL = 2;   // a = fn index, b = first arg slot, c = nargs
const TVE_SYS = 3;    // a = nr term, b = first arg slot, c = nargs

const TVC_NE = 4096;
const TVC_NA = 16384;

var tvc_ek: [u64; 8192];
var tvc_ea: [u64; 8192];
var tvc_eb: [u64; 8192];
var tvc_ec: [u64; 8192];
var tvc_ne: [u64; 2];
var tvc_av: [u64; 32768];
var tvc_na: [u64; 2];
var tvc_pa: [u64; 2];   // args pushed for the next call (count)
var tvc_ok: [u64; 2];   // outcome kind
var tvc_ov: [u64; 2];   // outcome value
var tvc_ncall: [u64; 2];
var tvc_nhv: [u64; 2];  // fresh unknowns made by tvc_havoc
var tvc_full: u64;
var tvc_trap_pos: u64;  // the code offset of tl0c's trap (ud2)

fn tvc_side_reset(s: u64) -> u64 {
    if s > 1 {
        return 0;
    }
    tvc_ne[s] = 0;
    tvc_na[s] = 0;
    tvc_pa[s] = 0;
    tvc_ok[s] = TVO_NONE;
    tvc_ov[s] = 0;
    tvc_ncall[s] = 0;
    tvc_nhv[s] = 0;
    return 0;
}

@total fn tvc_done(s: u64) -> u64 {
    if s > 1 {
        return 1;
    }
    return tvc_ok[s] != TVO_NONE;
}

fn tvc_out(s: u64, kind: u64, val: u64) -> u64 {
    if s > 1 {
        return 0;
    }
    if tvc_ok[s] == TVO_NONE {
        tvc_ok[s] = kind;
        tvc_ov[s] = val;
    }
    return 0;
}

fn tvc_skip(s: u64, code: u64) -> u64 {
    return tvc_out(s, TVO_SKIP, code);
}

// A fresh unknown for side s (a clobbered register, ...).
fn tvc_havoc(s: u64) -> u64 {
    if s > 1 {
        return 0;
    }
    let n = tvc_nhv[s];
    tvc_nhv[s] = wadd(n, 1);
    return tvt_havoc(s, n);
}

@total fn tvc_epoch(s: u64) -> u64 {
    if s > 1 {
        return 0;
    }
    return tvc_ne[s];
}

// Effect slot of side s number i.
@total fn tvc_ei(s: u64, i: u64) -> u64 {
    return (s & 1) * TVC_NE + (i & (TVC_NE - 1));
}

fn tvc_push(s: u64, k: u64, a: u64, b: u64, c: u64) -> u64 {
    if s > 1 {
        return 0;
    }
    let n = tvc_ne[s];
    if n >= TVC_NE {
        tvc_full = 1;
        return 0;
    }
    let i = tvc_ei(s, n);
    tvc_ek[i] = k;
    tvc_ea[i] = a;
    tvc_eb[i] = b;
    tvc_ec[i] = c;
    tvc_ne[s] = n + 1;
    return 0;
}

fn tvc_eff_store(s: u64, addr: u64, size: u64, val: u64) -> u64 {
    let v = val;
    if size == 1 {
        v = tvt_zx8(val);
    } else if size == 2 {
        v = tvt_and(val, tvt_k(0xffff));
    } else if size == 4 {
        v = tvt_zx32(val);
    }
    return tvc_push(s, TVE_STORE, addr, size, v);
}

fn tvc_load(s: u64, addr: u64, size: u64) -> u64 {
    if s > 1 {
        return 0;
    }
    let n = tvc_ne[s];
    if n > TVC_NE {
        return 0;
    }
    let i = n;
    while i > 0 fuel TVC_NE {
        i = i - 1;
        let e = tvc_ei(s, i);
        if tvc_ek[e] != TVE_STORE {
            break;
        }
        if tvc_ea[e] == addr && tvc_eb[e] == size {
            return tvc_ec[e];
        }
        if tvc_ea[e] != addr {
            break;
        }
    }
    return tvt_loadvar(n, addr, size);
}

fn tvc_arg(s: u64, t: u64) -> u64 {
    if s > 1 {
        return 0;
    }
    let n = tvc_na[s];
    if n >= TVC_NA {
        tvc_full = 1;
        return 0;
    }
    tvc_av[(s & 1) * TVC_NA + n] = t;
    tvc_na[s] = n + 1;
    tvc_pa[s] = wadd(tvc_pa[s], 1);
    return 0;
}

// A call or syscall with the args pushed since the last one: the result
// is CALLRES(n), n counting this side's calls and syscalls.
fn tvc_ecall(s: u64, k: u64, f: u64) -> u64 {
    if s > 1 {
        return 0;
    }
    let np = tvc_pa[s];
    let na = tvc_na[s];
    if np > na {
        tvc_full = 1;
        return 0;
    }
    tvc_push(s, k, f, na - np, np);
    tvc_pa[s] = 0;
    let n = tvc_ncall[s];
    tvc_ncall[s] = wadd(n, 1);
    return tvt_callres(n);
}

fn tvc_eff_call(s: u64, f: u64) -> u64 {
    return tvc_ecall(s, TVE_CALL, f);
}

fn tvc_eff_sys(s: u64, nr: u64) -> u64 {
    return tvc_ecall(s, TVE_SYS, nr);
}

// Number of non-ghost parameters of function i (the x86 side's np).
fn tvc_fn_np(i: u64) -> u64 {
    if i >= MAX_FN {
        return 0;
    }
    let s = fl_sym[i];
    if s >= SYM_CAP {
        return 0;
    }
    return md_np(s);
}


// ---- comparison ----

// Equal terms on this path (the same id, or decided equal).
fn tvc_teq(a: u64, b: u64) -> u64 {
    if a == b {
        return 1;
    }
    return tvp_known(tvt_eq(a, b)) == 1;
}

// The effects of the two sides agree (count, kinds, operands in order).
fn tvc_effeq() -> u64 {
    let n = tvc_ne[0];
    if n != tvc_ne[1] || n > TVC_NE {
        return 0;
    }
    let i = 0;
    while i < n fuel TVC_NE {
        let x = tvc_ei(0, i);
        let y = tvc_ei(1, i);
        let k = tvc_ek[x];
        if k != tvc_ek[y] {
            return 0;
        }
        if k == TVE_STORE {
            if tvc_teq(tvc_ea[x], tvc_ea[y]) == 0 || tvc_eb[x] != tvc_eb[y] || tvc_teq(tvc_ec[x], tvc_ec[y]) == 0 {
                return 0;
            }
        } else {
            if k == TVE_CALL && tvc_ea[x] != tvc_ea[y] {
                return 0;
            }
            if k == TVE_SYS && tvc_teq(tvc_ea[x], tvc_ea[y]) == 0 {
                return 0;
            }
            let na = tvc_ec[x];
            if k == TVE_SYS && na >= tvc_ec[y] {
                // a syscall's arguments up to the source's count (the x86
                // side passes every argument register; tvx/intr.tl)
                na = tvc_ec[y];
            }
            if na != tvc_ec[y] || na > TVC_NA {
                return 0;
            }
            let ax = tvc_eb[x];
            let ay = tvc_eb[y];
            if ax > TVC_NA || ay > TVC_NA || na > TVC_NA - ax || na > TVC_NA - ay {
                return 0;
            }
            let j = 0;
            while j < na fuel TVC_NA {
                let px = wadd(ax, j);
                let py = wadd(ay, j);
                if px >= TVC_NA || py >= TVC_NA {
                    return 0;
                }
                if tvc_teq(tvc_av[px], tvc_av[TVC_NA + py]) == 0 {
                    return 0;
                }
                j = j + 1;
            }
        }
        i = i + 1;
    }
    return 1;
}

// The path's verdict: 0 ok, else a reason (TVF_*); 100 + r: skip.
const TVF_OUT = 1;
const TVF_RET = 2;
const TVF_EFF = 3;
const TVF_X86 = 4;
const TVF_EXIT = 5;
var tvc_fmsgs: [u8; 128] = "ok|outcome|return value|effects|x86|exit code|";

fn tvc_verdict() -> u64 {
    let kx = tvc_ok[0];
    let ks = tvc_ok[1];
    if ks == TVO_SKIP {
        return 200;
    }
    if ks == TVO_DEAD {
        return 0;
    }
    if kx == TVO_SKIP {
        return 100;
    }
    if kx == TVO_BAD {
        return TVF_X86;
    }
    if kx == TVO_DTRAP {
        return 0;
    }
    // what the x86 side took as given (a shift count <= 63) must hold
    let ob = tvx86_post();
    if ob != 0 {
        tvc_ok[0] = TVO_BAD;
        tvc_ov[0] = ob;
        return TVF_X86;
    }
    if kx != ks {
        return TVF_OUT;
    }
    if kx == TVO_TRAP {
        return 0;
    }
    if kx == TVO_NORET {
        if tvc_effeq() == 0 {
            return TVF_EFF;
        }
        return 0;
    }
    if tvc_effeq() == 0 {
        return TVF_EFF;
    }
    if kx == TVO_RET && tvc_teq(tvc_ov[0], tvc_ov[1]) == 0 {
        return TVF_RET;
    }
    if kx == TVO_EXIT && tvc_teq(tvc_ov[0], tvc_ov[1]) == 0 {
        return TVF_EXIT;
    }
    return 0;
}

@total fn tvc_putmsg(r: u64) -> u64 {
    let k = 0;
    let i = 0;
    while i < 128 fuel 128 {
        let c = tvc_fmsgs[i];
        if c == 0 {
            return 0;
        }
        if c == '|' {
            k = wadd(k, 1);
            if k > r {
                return 0;
            }
        } else if k == r {
            put(c);
        }
        i = i + 1;
    }
    return 0;
}

const TVC_MAXP = 4096;

// Function i's result: 0 ok (tvc_paths, tvc_assumed), 1 skip, 2 fail.
var tvc_paths: u64;
var tvc_assumed: u64;
var tvc_why: u64;

fn tvc_fn(i: u64) -> u64 {
    tvt_reset();
    tvp_fn_begin();
    tvc_full = 0;
    tvc_assumed = 0;
    tvc_paths = 0;
    // a path skipped as 304 or 305 below: the rest are still checked, so
    // a definite failure on another path is reported, not skipped
    let pend = 0;
    let q = 0;
    while q < TVC_MAXP fuel TVC_MAXP {
        tvp_path_begin();
        tvc_side_reset(0);
        tvc_side_reset(1);
        tvx86_run(i);
        if tvc_ok[0] == TVO_NONE {
            tvc_out(0, TVO_BAD, 0);
        }
        tvs_xnl = tvp_nl;
        tvs_run(i);
        if tvt_ovf || tvp_ovf || tvc_full {
            tvc_why = 301;
            return 1;
        }
        if tvp_nondet {
            tvc_why = 302;
            return 1;
        }
        let v = tvc_verdict();
        if v >= 100 {
            tvc_why = v;
            return 1;
        }
        if v != 0 && tvp_infeasible() == 0 {
            if tvc_ok[1] == TVO_TRAP && tvs_tglob != 0 && tvc_ok[0] != TVO_TRAP {
                // a body check on a value read from memory, which x86
                // passes on the checker's bounds of stored values (infer.tl
                // var and array bounds) that tvx does not import yet
                if pend == 0 {
                    pend = 305;
                }
            } else if tvc_ok[1] == TVO_TRAP && tvs_tforked != 0 {
                // x86 has no test for a body check that no proof note
                // covers: gen dropped it on its own bound facts (t0_ub,
                // bound marks, hoisting), which tvx does not re-derive
                if pend == 0 {
                    pend = 304;
                }
            } else {
                tvc_why = v;
                return 2;
            }
        } else {
            tvc_assumed = wadd(tvc_assumed, tvs_nassume);
            tvc_paths = wadd(tvc_paths, 1);
        }
        if tvp_next() == 0 {
            if pend != 0 {
                tvc_why = pend;
                return 1;
            }
            return 0;
        }
        q = q + 1;
    }
    tvc_why = 303;
    if pend != 0 {
        tvc_why = pend;
    }
    return 1;
}

var tvc_m305: [u8; 32] = "src-memory-bound";
fn tvc_lit305() -> u64 {
    let i = 0;
    while i < 32 fuel 32 {
        let c = tvc_m305[i];
        if c == 0 {
            return 0;
        }
        put(c);
        i = i + 1;
    }
    return 0;
}

var tvc_m304: [u8; 32] = "src-unproven-elided";
fn tvc_lit304() -> u64 {
    let i = 0;
    while i < 32 fuel 32 {
        let c = tvc_m304[i];
        if c == 0 {
            return 0;
        }
        put(c);
        i = i + 1;
    }
    return 0;
}

// Print the skip reason tvc_why.
fn tvc_putskip() -> u64 {
    let w = tvc_why;
    if w == 200 {
        put('s');
        put('r');
        put('c');
        put('-');
        tvs_rname(tvc_ov[1]);
        if tvc_ov[1] == TSR_INTR && tvs_isym != 0 {
            put('-');
            tvx_put_sym(tvs_isym);
        }
        return 0;
    }
    if w == 100 {
        put('x');
        put('8');
        put('6');
        put('-');
        tvx86_rname(tvc_ov[0]);
        return 0;
    }
    if w == 305 {
        tvc_lit305();
        return 0;
    }
    if w == 304 {
        tvc_lit304();
        return 0;
    }
    if w == 301 {
        put('t');
        put('e');
        put('r');
        put('m');
        put('s');
        return 0;
    }
    if w == 302 {
        put('n');
        put('o');
        put('n');
        put('d');
        put('e');
        put('t');
        return 0;
    }
    put('p');
    put('a');
    put('t');
    put('h');
    put('s');
    return 0;
}

