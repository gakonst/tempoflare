// tl0c's WebAssembly backend: a syntax-directed generator next to gen.tl's
// x86-64, reading the same tokens and tables (the front end, decls and the
// safety checks run first, unchanged), emitting a wasm module through
// src-tl/wasm/mod.tl (the counterpart of elf.tl). tlc build0 wasm selects
// it (tlc build0 wasm-tf for the Cloudflare host's ABI, TEMPOFLARE.md).
//
// The map: the wasm operand stack is rax (an expression leaves its i64
// there), a tl0 local is a wasm i64 local, a global is linear memory at
// its gv_addr moved down to W_DATA_BASE (one data segment holds the
// initialized bytes), while is block + loop with the fuel counter in a
// local, return is a br to the body's outer block (the epilogue runs
// once). Every check gen.tl emits traps the same way here: + - * carries,
// / % by zero (wasm's own trap), shifts and rotations past 63, an index
// past its array's length, a u8 store above 255, a store32 above 2^32,
// exhausted fuel, the call depth past ASM_MAX_DEPTH (a wasm global), and
// a @pre the caller did not prove. A trap is unreachable, and the test host
// (tests/wasm/run.mjs) exits 132 as SIGILL does for ud2.
//
// Lazy results as in gen.tl: WK_VAL an i64 on the stack, WK_CMP an i32 0
// or 1 (a comparison not yet widened), WK_NAME a name (w_rsym, nothing
// emitted), WK_PLACE an element or field's address as an i32 on the stack
// (w_rty its type), WK_CADDR a place at a constant address (w_raddr,
// nothing emitted).
//
// Memory is static: one memory whose minimum is its maximum (no
// memory.grow), its size fixed at build time (TL_WASM_MEM MiB, default
// W_MEM_DEF, wasm32's 4 GiB: reserved, not touched). mmap and arena_alloc bump allocate in the heap
// past the data and trap when it is exhausted; the arena is carved from the
// heap's top at its first allocation (arena_reserve's size, else
// TL_WASM_ARENA MiB, default W_ARENA_DEF, 1 GiB).
//
// Intrinsics: syscalls go to the host import sys.syscall6 (mmap, munmap,
// mprotect and madvise stay inside: the heap), argc/argv/rdtsc to sys
// imports; call2 (the JIT) traps; the fences, pause and prefetch are 0;
// vcopy and vzero are memory.copy and memory.fill. In wasm-tf mode there
// are no sys imports: only the functions the program declares with
// @import("tf", "name") reach the host, and @export("name") exports a
// function. A wasm-tf module imports its memory as tf.memory (min = max,
// TL_WASM_MEM) and exports it again as memory.

const W_DATA_BASE = 65536;
const W_MEM_DEF = 4294967296;
const W_ARENA_DEF = 1073741824;
const W_MEM_MAX = 4294967296;
const W_LOC = 65536;
const W_LOOPS = 4096;
const W_TY_MAX = 64;

// result kinds
const WK_VAL = 0;
const WK_NAME = 1;
const WK_PLACE = 2;
const WK_CMP = 3;
const WK_CADDR = 4;

// the runtime helpers, in function index order after the imports
const WH_MULC = 0;
const WH_MULHI = 1;
const WH_BSWAP = 2;
const WH_ADC = 3;
const WH_SBB = 4;
const WH_MMAP = 5;
const WH_ARENA = 6;
const WH_ARES = 7;
const WH_SYS6 = 8;
const WH_VISZ = 9;
const WH_VEQ = 10;
const WH_EXIT = 11;
const WH_START = 12;
const W_NH = 13;

// the sys imports (sys mode only)
const WI_SYS6 = 0;
const WI_ARGC = 1;
const WI_ARGV = 2;
const WI_RDTSC = 3;
const W_NSYS = 4;

// the wasm globals
const WG_DEPTH = 0;
const WG_CARRY = 1;
const WG_HEAP = 2;
const WG_HTOP = 3;
const WG_AP = 4;
const WG_AE = 5;
const WG_ARES = 6;
const W_NG = 7;

const W_NAMES_CAP = 64;
// memory _start sys syscall6 argc argv rdtsc tf
var w_names: [u8; W_NAMES_CAP] = "memory_startsyssyscall6argcargvrdtsctf";

var w_tf: u64;          // 1: wasm-tf (no sys imports)
var w_mem_mb: u64;      // TL_WASM_MEM, MiB (0: the default)
var w_arena_mb: u64;    // TL_WASM_ARENA, MiB (0: W_ARENA_DEF)
var wf_idx: [u64; SYM_CAP];
var w_nsys: u64;
@capacity(MAX_FN, fatal) var w_nimp: u64;
var w_hbase: u64;
@capacity(MAX_FN, fatal) var w_ndef: u64;
var w_maxnp: u64;

// the function being compiled
var w_sbase: u64;       // its scratch locals S0..S3 (after the parameters)
var w_nl: u64;          // the next free local
var w_maxl: u64;
var wl_sym: [u64; W_LOC];
var wl_idx: [u64; W_LOC];
@capacity(W_LOC, fatal) var wl_n: u64;
var w_lab: u64;         // the open blocks, loops and ifs
var wlp_head: [u64; W_LOOPS];
var wlp_end: [u64; W_LOOPS];
@capacity(W_LOOPS, fatal) var wlp_n: u64;
var w_rsym: u64;
var w_rty: u64;
var w_raddr: u64;
var w_pk: u64;          // w_to_place's kind
var w_poff: u64;        // a WK_PLACE's constant offset not yet added (a memarg's)
var w_bufsym: u64;
var w_exit: u64;        // the block's last statement leaves (gen.tl t0_exit)
var w_dead: u64;        // a folded if always left (gen.tl t0_dead)


// Whether function s is an @import.
fn wx_import_of(s: u64) -> u64 {
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    return wx_im[s] != 0;
}

// The string token + 1 in tab (wx_im, wx_in, wx_ex) of s as a name.
fn wx_name(t: u64) -> u64 {
    if t == 0 || t > MAX_TOK {
        fail_at(1, 0);
    }
    ws_name_tok(t - 1);
    return 0;
}

// ---- emitting ----

@total fn w_i64c(v: u64) -> u64 {
    wf_b(0x42);
    wf_s(v);
    return 0;
}

// i32.const v, v below 2^32 (its bits as a signed 32-bit number)
fn w_i32c(v: u64) -> u64 {
    if v >= 4294967296 {
        fail_at(1, 0);
    }
    wf_b(0x41);
    if v >= 0x80000000 {
        wf_s(v | 0xffffffff00000000);
    } else {
        wf_s(v);
    }
    return 0;
}

@total fn w_lget(i: u64) -> u64 {
    wf_b(0x20);
    wf_u(i);
    return 0;
}

@total fn w_lset(i: u64) -> u64 {
    wf_b(0x21);
    wf_u(i);
    return 0;
}

@total fn w_ltee(i: u64) -> u64 {
    wf_b(0x22);
    wf_u(i);
    return 0;
}

@total fn w_gget(i: u64) -> u64 {
    wf_b(0x23);
    wf_u(i);
    return 0;
}

@total fn w_gset(i: u64) -> u64 {
    wf_b(0x24);
    wf_u(i);
    return 0;
}

@total fn w_callf(f: u64) -> u64 {
    wf_b(0x10);
    wf_u(f);
    return 0;
}

@total fn w_callh(h: u64) -> u64 {
    if w_hbase > 1048576 || h > 64 {
        fail_at(1, 0);
    }
    return w_callf(w_hbase + h);
}

// A block, loop or if opened (n 1) or n closed (w_close).
@total fn w_open() -> u64 {
    if w_lab >= 1048576 {
        t0_lim(11);
    }
    w_lab = w_lab + 1;
    return w_lab;
}

@total fn w_close(n: u64) -> u64 {
    if w_lab < n {
        fail_at(1, 0);
    }
    w_lab = w_lab - n;
    return 0;
}

// if the i32 on the stack: unreachable
@total fn w_trap_if() -> u64 {
    wf_b(0x04);
    wf_b(0x40);
    wf_b(0x00);
    wf_b(0x0b);
    return 0;
}

// an op with a memarg (align, offset 0)
@total fn w_mem(op: u64, al: u64) -> u64 {
    wf_b(op);
    wf_b(al);
    wf_b(0);
    return 0;
}

// the same with a constant offset (a place's pending w_poff): the
// effective address is the i32 plus it, unwrapped, as i32.add then the op
@total fn w_memo(op: u64, al: u64, off: u64) -> u64 {
    wf_b(op);
    wf_b(al);
    wf_u(off);
    return 0;
}

// The wasm address of data address a.
fn w_ga(a: u64) -> u64 {
    if a < T0_DATA_BASE {
        fail_at(1, 0);
    }
    let w = a - T0_DATA_BASE + W_DATA_BASE;
    if w >= W_MEM_MAX {
        t0_fail(240);
    }
    return w;
}

// The scratch locals.
@total fn w_sx(k: u64) -> u64 {
    if w_sbase > 1048576 || k > 3 {
        fail_at(1, 0);
    }
    return w_sbase + k;
}

// ---- locals ----

fn w_local(s: u64) -> u64 {
    let i = wl_n;
    if i > W_LOC {
        fail_at(1, 0);
    }
    while i > 0 fuel W_LOC {
        i = i - 1;
        if wl_sym[i] == s {
            let d = wl_idx[i];
            if d >= 1048576 {
                fail_at(1, 0);
            }
            return d + 1;
        }
    }
    return 0;
}

fn w_push_local(s: u64, d: u64) -> u64 {
    if wl_n == W_LOC {
        t0_lim(10);
    }
    wl_sym[wl_n] = s;
    wl_idx[wl_n] = d;
    wl_n = wl_n + 1;
    return 0;
}

fn w_slot() -> u64 {
    let d = w_nl;
    if d >= 1048576 {
        t0_lim(10);
    }
    w_nl = d + 1;
    if w_nl > w_maxl {
        w_maxl = w_nl;
    }
    return d;
}

// ---- values and places ----

// a u64 or u8 load from the i32 address on the stack plus off
fn w_load(t: u64, off: u64) -> u64 {
    if t >= MAX_TY {
        fail_at(1, 0);
    }
    let k = ty_kind[t];
    if k == TYK_U64 {
        w_memo(0x29, 3, off);
    } else if k == TYK_U8 {
        w_memo(0x31, 0, off);
    } else {
        t0_fail(35);
    }
    return 0;
}

// A place's pending offset onto its address (for its address as a value).
fn w_place_addr(off: u64) -> u64 {
    if off != 0 {
        w_i32c(off);
        wf_b(0x6a);
    }
    return 0;
}

// Global s as a place at a constant address (w_raddr): its type.
fn w_place_global(s: u64) -> u64 {
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    if gv_def[s] == 0 {
        if md_ghost_named(il_cur, s) {
            t0_fail(197);
        }
        t0_fail(30);
    }
    w_raddr = w_ga(gv_addr[s]);
    return gv_ty[s];
}

// Finish a lazy result as an i64 on the stack.
fn w_value(k: u64) -> u64 {
    if k == WK_VAL {
        return 0;
    }
    if k == WK_CMP {
        wf_b(0xad);
        return 0;
    }
    if k == WK_PLACE {
        w_load(w_rty, w_poff);
        return 0;
    }
    if k == WK_CADDR {
        w_i32c(0);
        w_load(w_rty, w_raddr);
        return 0;
    }
    let s = w_rsym;
    let d = w_local(s);
    if d != 0 {
        w_lget(d - 1);
        return 0;
    }
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    if cn_def[s] {
        w_i64c(cn_val[s]);
        return 0;
    }
    let t = w_place_global(s);
    w_i32c(0);
    w_load(t, w_raddr);
    return 0;
}

// Finish a lazy result as an i32 truth value.
fn w_cond(k: u64) -> u64 {
    if k == WK_CMP {
        return 0;
    }
    w_value(k);
    wf_b(0x50);
    wf_b(0x45);
    return 0;
}

// A lazy result as a place: its type; w_pk WK_CADDR (w_raddr) or WK_PLACE.
fn w_to_place(k: u64) -> u64 {
    if k == WK_NAME {
        w_pk = WK_CADDR;
        return w_place_global(w_rsym);
    }
    if k != WK_PLACE && k != WK_CADDR {
        t0_fail(34);
    }
    w_pk = k;
    return w_rty;
}

// A function's argument: an aggregate global or place passes its address.
fn w_arg(k: u64) -> u64 {
    if k == WK_NAME {
        let s = w_rsym;
        if s >= SYM_CAP {
            fail_at(1, 0);
        }
        if w_local(s) == 0 && cn_def[s] == 0 && gv_def[s] != 0 {
            if ty_aggregate(gv_ty[s]) {
                w_i64c(w_ga(gv_addr[s]));
                return 0;
            }
        }
    } else if k == WK_PLACE {
        if ty_aggregate(w_rty) {
            w_place_addr(w_poff);
            wf_b(0xad);
            return 0;
        }
    } else if k == WK_CADDR {
        if ty_aggregate(w_rty) {
            w_i64c(w_raddr);
            return 0;
        }
    }
    w_value(k);
    return 0;
}

// ---- expressions ----

// rax op rcx: the two i64s on the stack, op's checks as gen_op's; none
// when the checks proved the op at token ot cannot trap (gen.tl t0_pv).
fn w_binop(op: u64, ot: u64) -> u64 {
    if t0_pvop(op) && t0_pv(ot) {
        if op == P_PLUS {
            wf_b(0x7c);
        } else if op == P_MINUS {
            wf_b(0x7d);
        } else if op == P_STAR {
            wf_b(0x7e);
        } else if op == P_SLASH {
            wf_b(0x80);
        } else if op == P_PCT {
            wf_b(0x82);
        } else if op == P_SHL {
            wf_b(0x86);
        } else {
            wf_b(0x88);
        }
        return WK_VAL;
    }
    if op == P_PLUS {
        w_lset(w_sx(1));
        w_ltee(w_sx(0));
        w_lget(w_sx(1));
        wf_b(0x7c);
        w_ltee(w_sx(2));
        w_lget(w_sx(0));
        wf_b(0x54);
        w_trap_if();
        w_lget(w_sx(2));
    } else if op == P_MINUS {
        w_lset(w_sx(1));
        w_ltee(w_sx(0));
        w_lget(w_sx(1));
        wf_b(0x54);
        w_trap_if();
        w_lget(w_sx(0));
        w_lget(w_sx(1));
        wf_b(0x7d);
    } else if op == P_STAR {
        w_callh(WH_MULC);
    } else if op == P_SLASH {
        wf_b(0x80);
    } else if op == P_PCT {
        wf_b(0x82);
    } else if op == P_AMP {
        wf_b(0x83);
    } else if op == P_PIPE {
        wf_b(0x84);
    } else if op == P_CARET {
        wf_b(0x85);
    } else if op == P_SHL || op == P_SHR {
        w_ltee(w_sx(1));
        w_i64c(63);
        wf_b(0x56);
        w_trap_if();
        w_lget(w_sx(1));
        if op == P_SHL {
            wf_b(0x86);
        } else {
            wf_b(0x88);
        }
    } else {
        if op == P_EQEQ {
            wf_b(0x51);
        } else if op == P_NE {
            wf_b(0x52);
        } else if op == P_LT {
            wf_b(0x54);
        } else if op == P_LE {
            wf_b(0x58);
        } else if op == P_GT {
            wf_b(0x56);
        } else {
            wf_b(0x5a);
        }
        return WK_CMP;
    }
    return WK_VAL;
}

// Precedence climbing as gen_expr (gen_binop's levels): a lazy result.
@rec(T0_DEPTH256) fn w_expr(dep: u64, min: u64) -> u64 {
    if dep == 0 || dep > T0_DEPTH256 {
        t0_fail(48);
    }
    t0_deep();
    let k = w_unary(dep - 1);
    let steps = 0;
    while steps < MAX_TOK fuel MAX_TOK {
        let lv = gen_binop();
        if lv == 0 || lv < min {
            break;
        }
        let ot = tp;
        if ot >= MAX_TOK {
            fail_at(1, 0);
        }
        let op = tok_val[ot];
        tp = ot + 1;
        if op == P_ANDAND || op == P_OROR {
            w_cond(k);
            wf_b2(0x04, 0x7f);
            w_open();
            if op == P_ANDAND {
                w_cond(w_expr(dep - 1, lv + 1));
                wf_b(0x05);
                wf_b2(0x41, 0);
            } else {
                wf_b2(0x41, 1);
                wf_b(0x05);
                w_cond(w_expr(dep - 1, lv + 1));
            }
            wf_b(0x0b);
            w_close(1);
            k = WK_CMP;
        } else {
            w_value(k);
            w_value(w_expr(dep - 1, lv + 1));
            k = w_binop(op, ot);
        }
        steps = steps + 1;
    }
    return k;
}

// "!" unary, a number, ( expr ), a call or a name, then postfix [i] and .f.
@rec(T0_DEPTH256) fn w_unary(dep: u64) -> u64 {
    if dep == 0 || dep > T0_DEPTH256 {
        t0_fail(48);
    }
    t0_deep();
    if eat_p(P_BANG) {
        w_cond(w_unary(dep - 1));
        wf_b(0x45);
        return WK_CMP;
    }
    let k = WK_VAL;
    let p = tp;
    if p >= MAX_TOK {
        fail_at(1, 0);
    }
    if tok_kind[p] == TK_NUM {
        w_i64c(tok_val[p]);
        tp = p + 1;
    } else if eat_p(P_LP) {
        k = w_expr(dep - 1, 1);
        want_p(P_RP);
    } else {
        let n = p_ident();
        if eat_p(P_LP) {
            k = w_call(dep - 1, n);
        } else {
            k = WK_NAME;
            w_rsym = n;
        }
    }
    let steps = 0;
    while steps < MAX_TOK fuel MAX_TOK {
        if eat_p(P_LS) {
            let t = 0;
            let kb = 0;
            if k == WK_NAME {
                let s = w_rsym;
                if s >= SYM_CAP {
                    fail_at(1, 0);
                }
                if gv_def[s] == 0 {
                    t0_fail(30);
                }
                t = gv_ty[s];
                w_raddr = w_ga(gv_addr[s]);
                kb = WK_CADDR;
            } else {
                t = w_to_place(k);
                kb = w_pk;
            }
            if t >= MAX_TY {
                fail_at(1, 0);
            }
            if ty_kind[t] != TYK_ARR {
                t0_fail(31);
            }
            let e = ty_a[t];
            w_index(dep - 1, kb, ty_b[t], ty_size(e));
            k = w_pk;
            w_rty = e;
        } else if eat_p(P_DOT) {
            let t = w_to_place(k);
            let kb = w_pk;
            let base = w_raddr;
            let f = p_ident();
            if t >= MAX_TY {
                fail_at(1, 0);
            }
            if ty_kind[t] != TYK_STRUCT {
                t0_fail(32);
            }
            let a = ty_a[t];
            if a >= SYM_CAP {
                fail_at(1, 0);
            }
            let r = st_of[a];
            if r == 0 {
                t0_fail(24);
            }
            if r > MAX_ST {
                fail_at(1, 0);
            }
            let i = st_first[r - 1];
            let nf = st_nf[r - 1];
            if i > MAX_FD || nf > MAX_FD {
                fail_at(1, 0);
            }
            let e = i + nf;
            if e > MAX_FD {
                fail_at(1, 0);
            }
            while i < e && i < MAX_FD && fd_sym[i] != f fuel MAX_FD {
                i = i + 1;
            }
            if i == e {
                t0_fail(33);
            }
            if i >= MAX_FD {
                fail_at(1, 0);
            }
            let off = fd_off[i];
            if off >= W_MEM_MAX {
                t0_fail(240);
            }
            if kb == WK_CADDR {
                if base >= W_MEM_MAX {
                    t0_fail(240);
                }
                w_raddr = base + off;
            } else {
                let po = w_poff;
                if po >= W_MEM_MAX || po + off >= W_MEM_MAX {
                    t0_fail(240);
                }
                w_poff = po + off;
            }
            k = kb;
            w_rty = fd_ty[i];
        } else {
            return k;
        }
        steps = steps + 1;
    }
    return k;
}

// a[i] after "[": i < n checked (unless a number or const below n), the
// element's address (sz bytes each) a place; kb the base's kind (WK_CADDR
// at w_raddr, or WK_PLACE on the stack). Sets w_pk.
@rec(T0_DEPTH256) fn w_index(dep: u64, kb: u64, n: u64, sz: u64) -> u64 {
    if dep == 0 || dep > T0_DEPTH256 {
        t0_fail(48);
    }
    let base = w_raddr;
    // a WK_PLACE base's pending offset stays pending past the element's
    let bo = w_poff;
    if bo >= W_MEM_MAX {
        t0_fail(240);
    }
    let p = tp;
    if p >= T0_TOK2 {
        fail_at(1, 0);
    }
    let tk = tok_kind[p];
    if (tk == TK_NUM || tk == TK_IDENT) && tok_kind[p + 1] == TK_P && tok_val[p + 1] == P_RS {
        let v = tok_val[p];
        let ok = 0;
        let c = 0;
        if tk == TK_NUM {
            ok = 1;
            c = v;
        } else if v > S_CONTINUE && v < SYM_CAP && w_local(v) == 0 && cn_def[v] != 0 {
            ok = 1;
            c = cn_val[v];
        }
        if ok && c < n && sz < W_MEM_MAX && c < W_MEM_MAX && c * sz < W_MEM_MAX && base < W_MEM_MAX {
            tp = p + 2;
            if kb == WK_CADDR {
                w_raddr = base + c * sz;
                if w_raddr >= W_MEM_MAX {
                    t0_fail(240);
                }
                w_pk = WK_CADDR;
                return 0;
            }
            if bo + c * sz >= W_MEM_MAX {
                t0_fail(240);
            }
            w_poff = bo + c * sz;
            w_pk = WK_PLACE;
            return 0;
        }
    }
    w_value(w_expr(dep - 1, 1));
    want_p(P_RS);
    if t0_pv_ix(p) == 0 {
        // i >= n traps (unless the checks proved it in bounds)
        w_ltee(w_sx(0));
        w_i64c(n);
        wf_b(0x5a);
        w_trap_if();
        w_lget(w_sx(0));
    }
    wf_b(0xa7);
    if sz != 1 {
        if sz >= W_MEM_MAX {
            t0_fail(240);
        }
        w_i32c(sz);
        wf_b(0x6c);
    }
    if kb == WK_CADDR {
        if base >= W_MEM_MAX {
            t0_fail(240);
        }
        w_poff = base;
    } else {
        wf_b(0x6a);
        w_poff = bo;
    }
    w_pk = WK_PLACE;
    return 0;
}

// An intrinsic's arguments, each an i64 in order, but the one at bufpos
// (a buffer's bare name: w_bufsym, nothing emitted; MAX_TOK for none);
// after "(", through ")". Their count.
@rec(T0_DEPTH256) fn w_iargs(dep: u64, bufpos: u64) -> u64 {
    if dep == 0 || dep > T0_DEPTH256 {
        t0_fail(48);
    }
    let na = 0;
    while na < MAX_TOK && eat_p(P_RP) == 0 fuel MAX_TOK {
        let k = w_expr(dep - 1, 1);
        if na == bufpos {
            if k != WK_NAME {
                t0_fail(40);
            }
            w_bufsym = w_rsym;
        } else {
            w_value(k);
        }
        na = na + 1;
        if eat_p(P_COMMA) == 0 {
            want_p(P_RP);
            break;
        }
    }
    return na;
}

// w_bufsym, a symbol.
@total fn w_bsym() -> u64 {
    if w_bufsym >= SYM_CAP {
        fail_at(1, 0);
    }
    return w_bufsym;
}

@total fn w_nargs(na: u64, want: u64) -> u64 {
    if na != want {
        t0_fail(39);
    }
    return 0;
}

// The byte buffer w_bufsym (gen_byte_buf): its length.
fn w_buf_len() -> u64 {
    let t = gen_byte_buf(w_bufsym);
    if t >= MAX_TY {
        fail_at(1, 0);
    }
    return ty_b[t];
}

// read/write/argv's (off, len) in S1, S2: off + len must not carry nor
// pass n, the buffer's length.
fn w_rw_check(n: u64) -> u64 {
    w_lget(w_sx(1));
    w_lget(w_sx(2));
    wf_b(0x7c);
    w_ltee(w_sx(3));
    w_lget(w_sx(1));
    wf_b(0x54);
    w_trap_if();
    w_lget(w_sx(3));
    w_i64c(n);
    wf_b(0x56);
    w_trap_if();
    return 0;
}

// A call of n after its "(": its result's kind (WK_VAL or WK_CMP).
@rec(T0_DEPTH256) fn w_call(dep: u64, n: u64) -> u64 {
    if dep == 0 || dep > T0_DEPTH256 {
        t0_fail(48);
    }
    if n >= SYM_CAP {
        fail_at(1, 0);
    }
    if n == S_NEG {
        w_i64c(0);
        w_nargs(w_iargs(dep - 1, MAX_TOK), 1);
        wf_b(0x7d);
        return 0;
    }
    if n == S_READ || n == S_WRITE {
        // fd, buf, off, len: S0, -, S1, S2
        w_nargs(w_iargs(dep - 1, 1), 4);
        w_lset(w_sx(2));
        w_lset(w_sx(1));
        w_lset(w_sx(0));
        w_rw_check(w_buf_len());
        let a = w_ga(gv_addr[w_bsym()]);
        if w_tf {
            wf_b(0x00);
            return 0;
        }
        if n == S_READ {
            w_i64c(0);
        } else {
            w_i64c(1);
        }
        w_lget(w_sx(0));
        w_lget(w_sx(1));
        w_i64c(a);
        wf_b(0x7c);
        w_lget(w_sx(2));
        w_i64c(0);
        w_i64c(0);
        w_i64c(0);
        w_callf(WI_SYS6);
        return 0;
    }
    if n == S_ARGV {
        // i, buf, off, cap: S0, -, S1, S2
        w_nargs(w_iargs(dep - 1, 1), 4);
        w_lset(w_sx(2));
        w_lset(w_sx(1));
        w_lset(w_sx(0));
        w_rw_check(w_buf_len());
        let a = w_ga(gv_addr[w_bsym()]);
        if w_tf {
            wf_b(0x00);
            return 0;
        }
        w_lget(w_sx(0));
        w_lget(w_sx(1));
        w_i64c(a);
        wf_b(0x7c);
        w_lget(w_sx(2));
        w_callf(WI_ARGV);
        w_ltee(w_sx(0));
        w_i64c(18446744073709551615);
        wf_b(0x51);
        w_trap_if();
        w_lget(w_sx(0));
        return 0;
    }
    if n == S_BUFADDR {
        w_nargs(w_iargs(dep - 1, 0), 1);
        gen_byte_buf(w_bufsym);
        w_i64c(w_ga(gv_addr[w_bsym()]));
        return 0;
    }
    if n == S_EXIT || n == S_ARENA || n == S_MMAP || n == S_ARENA_RESERVE || n == S_BSWAP || n == S_NOT || n == S_PREFETCH || n == S_LOAD64 || n == S_LOAD8 || n == S_LOAD32 {
        w_nargs(w_iargs(dep - 1, MAX_TOK), 1);
        if n == S_EXIT {
            w_callh(WH_EXIT);
        } else if n == S_ARENA {
            w_callh(WH_ARENA);
        } else if n == S_MMAP {
            w_callh(WH_MMAP);
        } else if n == S_ARENA_RESERVE {
            w_callh(WH_ARES);
        } else if n == S_BSWAP {
            w_callh(WH_BSWAP);
        } else if n == S_NOT {
            w_i64c(18446744073709551615);
            wf_b(0x85);
        } else if n == S_PREFETCH {
            wf_b(0x1a);
            w_i64c(0);
        } else {
            wf_b(0xa7);
            if n == S_LOAD64 {
                w_mem(0x29, 3);
            } else if n == S_LOAD8 {
                w_mem(0x31, 0);
            } else {
                w_mem(0x35, 2);
            }
        }
        return 0;
    }
    if n == S_STORE64 || n == S_STORE8 || n == S_STORE32 || n == S_STORE64_NT {
        // the address first (wrapped), then the value (store8's proven at
        // most 255: gen.tl t0_pv_call)
        let pvc = t0_pv_call(tp);
        let na = 0;
        if eat_p(P_RP) == 0 {
            w_value(w_expr(dep - 1, 1));
            wf_b(0xa7);
            na = 1;
            if eat_p(P_COMMA) {
                let m = w_iargs(dep - 1, MAX_TOK);
                if m > MAX_TOK {
                    fail_at(1, 0);
                }
                na = na + m;
            } else {
                want_p(P_RP);
            }
        }
        w_nargs(na, 2);
        w_ltee(w_sx(0));
        if n == S_STORE8 && pvc {
            w_mem(0x3c, 0);
        } else if n == S_STORE8 {
            w_i64c(255);
            wf_b(0x56);
            w_trap_if();
            w_lget(w_sx(0));
            w_mem(0x3c, 0);
        } else if n == S_STORE32 {
            w_i64c(4294967295);
            wf_b(0x56);
            w_trap_if();
            w_lget(w_sx(0));
            w_mem(0x3e, 2);
        } else {
            w_mem(0x37, 3);
        }
        w_lget(w_sx(0));
        return 0;
    }
    if n == S_WADD || n == S_WSUB || n == S_WMUL || n == S_SAR || n == S_SLT || n == S_MULHI || n == S_ROTL || n == S_ROTR {
        // the count proven at most 63 (gen.tl t0_pv_call)
        let w_pvc = t0_pv_call(tp);
        w_nargs(w_iargs(dep - 1, MAX_TOK), 2);
        if n == S_WADD {
            wf_b(0x7c);
        } else if n == S_WSUB {
            wf_b(0x7d);
        } else if n == S_WMUL {
            wf_b(0x7e);
        } else if n == S_SLT {
            wf_b(0x53);
            return WK_CMP;
        } else if n == S_MULHI {
            w_callh(WH_MULHI);
        } else {
            if w_pvc == 0 {
                w_ltee(w_sx(1));
                w_i64c(63);
                wf_b(0x56);
                w_trap_if();
                w_lget(w_sx(1));
            }
            if n == S_SAR {
                wf_b(0x87);
            } else if n == S_ROTL {
                wf_b(0x89);
            } else {
                wf_b(0x8a);
            }
        }
        return 0;
    }
    if n == S_ADC || n == S_SBB || n == S_MPROTECT || n == S_CALL2 {
        w_nargs(w_iargs(dep - 1, MAX_TOK), 3);
        if n == S_ADC {
            w_callh(WH_ADC);
        } else if n == S_SBB {
            w_callh(WH_SBB);
        } else if n == S_MPROTECT {
            wf_b(0x1a);
            wf_b(0x1a);
            wf_b(0x1a);
            w_i64c(0);
        } else {
            // call2: the JIT has no wasm form
            wf_b(0x00);
        }
        return 0;
    }
    if n == S_SYSCALL6 {
        w_nargs(w_iargs(dep - 1, MAX_TOK), 7);
        w_callh(WH_SYS6);
        return 0;
    }
    if n == S_ARGC || n == S_CARRY || n == S_CALLDEPTH || n == S_MFENCE || n == S_PAUSE || n == S_RDTSC || n == S_SFENCE || n == S_FENCE_SL {
        w_nargs(w_iargs(dep - 1, MAX_TOK), 0);
        if n == S_ARGC {
            if w_tf {
                w_i64c(0);
            } else {
                w_callf(WI_ARGC);
            }
        } else if n == S_CARRY {
            w_gget(WG_CARRY);
        } else if n == S_CALLDEPTH {
            w_gget(WG_DEPTH);
        } else if n == S_RDTSC && w_tf == 0 {
            w_callf(WI_RDTSC);
        } else {
            w_i64c(0);
        }
        return 0;
    }
    if n == S_VCOPY || n == S_VZERO {
        let na = 0;
        if eat_p(P_RP) == 0 {
            w_value(w_expr(dep - 1, 1));
            wf_b(0xa7);
            na = 1;
            if n == S_VZERO {
                wf_b2(0x41, 0);
            }
            while na < 3 && eat_p(P_COMMA) fuel 3 {
                w_value(w_expr(dep - 1, 1));
                wf_b(0xa7);
                na = na + 1;
            }
            want_p(P_RP);
        }
        if n == S_VCOPY {
            w_nargs(na, 3);
            wf_b(0xfc);
            wf_u(10);
            wf_b2(0, 0);
        } else {
            w_nargs(na, 2);
            wf_b(0xfc);
            wf_u(11);
            wf_b(0);
        }
        w_i64c(0);
        return 0;
    }
    if n == S_VISZERO {
        w_nargs(w_iargs(dep - 1, MAX_TOK), 2);
        w_callh(WH_VISZ);
        return 0;
    }
    if n == S_VEQ {
        w_nargs(w_iargs(dep - 1, MAX_TOK), 3);
        w_callh(WH_VEQ);
        return 0;
    }
    if fn_def[n] == 0 {
        t0_fail(43);
    }
    // a function: its arguments (a ghost's erased), then call
    let na = 0;
    let args = 0;
    while args < MAX_TOK && eat_p(P_RP) == 0 fuel MAX_TOK {
        if md_ghost_arg(n, args) {
            tp = md_arg_skip(tp);
        } else {
            w_arg(w_expr(dep - 1, 1));
            na = na + 1;
        }
        if eat_p(P_COMMA) == 0 {
            want_p(P_RP);
            break;
        }
        args = args + 1;
    }
    if na != md_np(n) {
        t0_fail(44);
    }
    w_callf(wf_idx[n]);
    return 0;
}

// ---- statements ----

@rec(T0_DEPTH256) fn w_block(dep: u64) -> u64 {
    if dep == 0 || dep > T0_DEPTH256 {
        t0_fail(48);
    }
    want_p(P_LB);
    let nl = wl_n;
    let ns = w_nl;
    w_exit = 0;
    let steps = 0;
    while steps < MAX_TOK && eat_p(P_RB) == 0 fuel MAX_TOK {
        if tp >= MAX_TOK {
            fail_at(1, 0);
        }
        if tok_kind[tp] == TK_EOF {
            t0_fail(16);
        }
        let ex = tk_is_kw(S_RETURN) || tk_is_kw(S_BREAK) || tk_is_kw(S_CONTINUE);
        w_stmt(dep - 1);
        w_exit = ex;
        if w_dead {
            // a folded if that always leaves: the rest never runs
            w_dead = 0;
            w_exit = 1;
            tp = t0_skip_rest(tp);
        }
        steps = steps + 1;
    }
    wl_n = nl;
    w_nl = ns;
    return 0;
}

// After "if": the condition, the block, then else or else if. An if on
// constants (gen.tl t0_kfold: X op Y of numbers and consts, or X op Y &&
// ...) compiles only the branch that runs, as gen.tl does, so a branch for
// another build (a const switch) need not compile here either.
@rec(T0_DEPTH256) fn w_if(dep: u64) -> u64 {
    if dep == 0 || dep > T0_DEPTH256 {
        t0_fail(48);
    }
    t0_deep();
    let kf = t0_kfold(tp);
    if kf == 1 || kf == 2 {
        return w_kif(dep - 1, kf == 2);
    }
    if kf == 3 {
        tp = t0_kf_at;
    }
    w_cond(w_expr(dep - 1, 1));
    wf_b2(0x04, 0x40);
    w_open();
    w_block(dep - 1);
    if eat_kw(S_ELSE) {
        wf_b(0x05);
        if eat_kw(S_IF) {
            let nl = wl_n;
            let ns = w_nl;
            w_if(dep - 1);
            // the then block may fall through
            w_dead = 0;
            wl_n = nl;
            w_nl = ns;
        } else {
            w_block(dep - 1);
        }
    }
    wf_b(0x0b);
    w_close(1);
    return 0;
}

// A folded if (t0_kf_lb its block): the branch that runs, inline. When it
// always leaves, w_dead tells the enclosing block the rest never runs.
@rec(T0_DEPTH256) fn w_kif(dep: u64, taken: u64) -> u64 {
    if dep == 0 || dep > T0_DEPTH256 {
        t0_fail(48);
    }
    let dead = 0;
    if taken {
        tp = t0_kf_lb;
        w_block(dep - 1);
        dead = w_exit;
        let steps = 0;
        while steps < MAX_TOK && eat_kw(S_ELSE) fuel MAX_TOK {
            if eat_kw(S_IF) {
                let t = tp;
                let depth = 0;
                while t < MAX_TOK && tok_kind[t] != TK_EOF && !(depth == 0 && tok_kind[t] == TK_P && tok_val[t] == P_LB) fuel MAX_TOK {
                    if tok_kind[t] == TK_P && (tok_val[t] == P_LP || tok_val[t] == P_LS) {
                        if depth >= MAX_TOK {
                            fail_at(1, 0);
                        }
                        depth = depth + 1;
                    } else if tok_kind[t] == TK_P && (tok_val[t] == P_RP || tok_val[t] == P_RS) && depth > 0 {
                        depth = depth - 1;
                    }
                    t = t + 1;
                }
                tp = t;
            }
            tp = t0_kf_skip(tp);
            steps = steps + 1;
        }
    } else {
        tp = t0_kf_skip(t0_kf_lb);
        if eat_kw(S_ELSE) {
            if eat_kw(S_IF) {
                let nl = wl_n;
                let ns = w_nl;
                w_if(dep - 1);
                dead = w_dead;
                wl_n = nl;
                w_nl = ns;
            } else {
                w_block(dep - 1);
                dead = w_exit;
            }
        }
    }
    w_dead = dead;
    return 0;
}

// After "while": block (break) + loop (continue: the condition again);
// the condition, then the fuel step (the counter at 0 traps), the body.
@rec(T0_DEPTH256) fn w_while(dep: u64) -> u64 {
    if dep == 0 || dep > T0_DEPTH256 {
        t0_fail(48);
    }
    t0_deep();
    let j = tp;
    while j < T0_TOK2 && !(tok_kind[j] == TK_IDENT && tok_val[j] == S_FUEL) fuel MAX_TOK {
        if tok_kind[j] == TK_EOF {
            t0_fail(11);
        }
        j = j + 1;
    }
    if j >= T0_TOK2 {
        fail_at(1, 0);
    }
    let fv = 0;
    let fk = tok_kind[j + 1];
    let fs = tok_val[j + 1];
    if fk == TK_NUM {
        fv = fs;
    } else if fk == TK_IDENT && fs > S_CONTINUE {
        if fs >= SYM_CAP {
            fail_at(1, 0);
        }
        if cn_def[fs] == 0 {
            t0_fail(38);
        }
        fv = cn_val[fs];
    } else {
        t0_fail(12);
    }
    if !(tok_kind[j + 2] == TK_P && tok_val[j + 2] == P_LB) {
        t0_fail(10);
    }
    // the checks proved the fuel lasts (gen.tl t0_pv at "fuel"): no counter
    let nf = t0_pv(j);
    let fd = w_slot();
    if nf == 0 {
        w_i64c(fv);
        w_lset(fd);
    }
    wf_b2(0x02, 0x40);
    let le = w_open();
    wf_b2(0x03, 0x40);
    let lh = w_open();
    w_cond(w_expr(dep - 1, 1));
    wf_b(0x45);
    wf_b(0x0d);
    if w_lab < le {
        fail_at(1, 0);
    }
    wf_u(w_lab - le);
    want_kw(S_FUEL);
    t0_adv();
    // fuel: 0 traps, else one less
    if nf == 0 {
        w_lget(fd);
        wf_b(0x50);
        w_trap_if();
        w_lget(fd);
        w_i64c(1);
        wf_b(0x7d);
        w_lset(fd);
    }
    if wlp_n == W_LOOPS {
        t0_lim(11);
    }
    wlp_head[wlp_n] = lh;
    wlp_end[wlp_n] = le;
    wlp_n = wlp_n + 1;
    w_block(dep - 1);
    if wlp_n == 0 {
        fail_at(1, 0);
    }
    wlp_n = wlp_n - 1;
    wf_b2(0x0c, 0);
    wf_b(0x0b);
    wf_b(0x0b);
    w_close(2);
    if w_nl == 0 {
        fail_at(1, 0);
    }
    w_nl = w_nl - 1;
    return 0;
}

@rec(T0_DEPTH256) fn w_stmt(dep: u64) -> u64 {
    if dep == 0 || dep > T0_DEPTH256 {
        t0_fail(48);
    }
    if eat_kw(S_LET) {
        let n = p_ident();
        if n < SYM_CAP && cn_def[n] != 0 && il_kbound(n) == 0 {
            t0_fail(117);
        }
        if eat_p(P_COLON) {
            p_ty();
        }
        want_p(P_EQ);
        let ge = md_ghost_end(tp);
        if ge != 0 {
            tp = ge;
            return 0;
        }
        w_value(w_expr(dep - 1, 1));
        want_p(P_SEMI);
        let d = w_slot();
        w_lset(d);
        w_push_local(n, d);
        return 0;
    }
    if eat_kw(S_IF) {
        w_if(dep - 1);
        return 0;
    }
    if eat_kw(S_WHILE) {
        w_while(dep - 1);
        return 0;
    }
    if eat_kw(S_RETURN) {
        if eat_p(P_SEMI) {
            w_i64c(0);
        } else {
            w_value(w_expr(dep - 1, 1));
            want_p(P_SEMI);
        }
        if w_lab == 0 {
            fail_at(1, 0);
        }
        wf_b(0x0c);
        wf_u(w_lab - 1);
        return 0;
    }
    if eat_kw(S_BREAK) || eat_kw(S_CONTINUE) {
        let t = tp;
        if t == 0 || t >= MAX_TOK {
            fail_at(1, 0);
        }
        let brk = tok_val[t - 1] == S_BREAK;
        want_p(P_SEMI);
        if wlp_n == 0 {
            t0_fail(37);
        }
        let l = wlp_head[wlp_n - 1];
        if brk {
            l = wlp_end[wlp_n - 1];
        }
        if l > w_lab {
            fail_at(1, 0);
        }
        wf_b(0x0c);
        wf_u(w_lab - l);
        return 0;
    }
    let s0 = tp;
    let k = w_expr(dep - 1, 1);
    if eat_p(P_EQ) {
        if s0 >= MAX_TOK || tok_kind[s0] != TK_IDENT {
            t0_fail(36);
        }
        if k == WK_NAME {
            let d = w_local(w_rsym);
            if d != 0 {
                w_value(w_expr(dep - 1, 1));
                want_p(P_SEMI);
                w_lset(d - 1);
                return 0;
            }
        }
        let t = w_to_place(k);
        let po = w_poff;
        if w_pk == WK_CADDR {
            w_i32c(0);
            po = w_raddr;
        }
        if t >= MAX_TY {
            fail_at(1, 0);
        }
        let tk = ty_kind[t];
        w_value(w_expr(dep - 1, 1));
        want_p(P_SEMI);
        if tk == TYK_U64 {
            w_memo(0x37, 3, po);
        } else if tk == TYK_U8 {
            w_ltee(w_sx(0));
            w_i64c(255);
            wf_b(0x56);
            w_trap_if();
            w_lget(w_sx(0));
            w_memo(0x3c, 0, po);
        } else {
            t0_fail(36);
        }
        return 0;
    }
    w_value(k);
    want_p(P_SEMI);
    wf_b(0x1a);
    return 0;
}

// ---- functions ----

// At the return of function s: when s ends a generation, its caches
// emptied (gens.tl gn_emit_clear; the memos have no wasm form).
fn w_gn_clear(s: u64) -> u64 {
    if gn_mrdy == 0 || gn_n == 0 {
        return 0;
    }
    let g = 0;
    while g < gn_n && g < GN_MAX fuel GN_MAX {
        if gn_ender[g] == s {
            let v = 0;
            while v < n_vr && v < MAX_VR fuel MAX_VR {
                let n = vr_sym[v];
                if n >= SYM_CAP {
                    fail_at(1, 0);
                }
                let c = gn_vcache[n];
                if c != 0 && c <= SYM_CAP && gn_of[c - 1] == g + 1 {
                    let sz = ty_size(gv_ty[n]);
                    if sz > 8 * GN_CACHE_WORDS {
                        fail_at(150, vr_line[v]);
                    }
                    let base = w_ga(gv_addr[n]);
                    let w = 0;
                    while 8 * w < sz && w < GN_CACHE_WORDS fuel GN_CACHE_WORDS {
                        w_i32c(base + 8 * w);
                        w_i64c(0);
                        w_mem(0x37, 3);
                        w = w + 1;
                    }
                }
                v = v + 1;
            }
        }
        g = g + 1;
    }
    return 0;
}

// Function i of the source: the depth guard, the body in a block a
// return leaves, the depth back down.
fn w_func(i: u64) -> u64 {
    if i >= MAX_FN {
        fail_at(1, 0);
    }
    let s = fl_sym[i];
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    il_cur = i;
    tp = fl_tok[i];
    wl_n = 0;
    wlp_n = 0;
    w_lab = 0;
    let np = md_np(s);
    let k = 0;
    want_p(P_LP);
    let steps = 0;
    while steps < MAX_TOK && eat_p(P_RP) == 0 fuel MAX_TOK {
        let p = p_ident();
        if p < SYM_CAP && cn_def[p] != 0 {
            t0_fail(117);
        }
        want_p(P_COLON);
        p_ty();
        if md_ghost_arg(s, steps) == 0 {
            w_push_local(p, k);
            k = k + 1;
        }
        if eat_p(P_COMMA) == 0 {
            want_p(P_RP);
            break;
        }
        steps = steps + 1;
    }
    if k != np {
        fail_at(1, 0);
    }
    if eat_p(P_ARROW) {
        p_ty();
    }
    w_sbase = np;
    w_nl = np + 4;
    w_maxl = w_nl;
    // depth + 1 > ASM_MAX_DEPTH traps; a depth-free function (gen.tl
    // t0_depth_free: no chain through it nears the limit) keeps no count
    let df = t0_dfree[i] != 0;
    if df == 0 {
        w_gget(WG_DEPTH);
        w_i64c(1);
        wf_b(0x7c);
        w_gset(WG_DEPTH);
        w_gget(WG_DEPTH);
        w_i64c(ASM_MAX_DEPTH);
        wf_b(0x56);
        w_trap_if();
    }
    wf_b2(0x02, 0x7e);
    w_lab = 1;
    if sf_pv_sck(i) && sf_pv_cs(MAX_TOK) == 0 {
        w_span_entry(i);
    }
    if sf_pv_ck(i) {
        // the @pre a caller did not prove (gen.tl t0_pre_entry)
        let ps = sf_pret[s];
        if ps == 0 || ps >= MAX_TOK {
            fail_at(1, 0);
        }
        let bt = tp;
        tp = ps;
        w_cond(w_expr(T0_DEPTH256, 1));
        wf_b(0x45);
        w_trap_if();
        tp = bt;
    }
    w_block(T0_DEPTH256);
    w_i64c(0);
    wf_b(0x0b);
    w_lab = 0;
    w_gn_clear(s);
    if df == 0 {
        w_gget(WG_DEPTH);
        w_i64c(1);
        wf_b(0x7d);
        w_gset(WG_DEPTH);
    }
    wf_b(0x0b);
    if w_maxl < np {
        fail_at(1, 0);
    }
    wm_body(w_maxl - np);
    return 0;
}

// Function i's @span lengths on entry, as gen.tl t0_span_entry: each
// @span(p, n * K) of a parameter n is n <= 2^47 / K, else the trap.
fn w_span_entry(i: u64) -> u64 {
    if i >= MAX_FN {
        fail_at(1, 0);
    }
    let y = fl_sym[i];
    if y >= SYM_CAP {
        fail_at(1, 0);
    }
    let np = md_np(y);
    let t = rg_spn[y];
    if t == 0 {
        return 0;
    }
    let e = sf_match(t - 1);
    let g = 0;
    while g < MAX_TOK && t < MAX_TOK && t + 2 < e fuel MAX_TOK {
        g = g + 1;
        il_kundo(il_kb, il_kn);
        let pk = SF_NONE;
        if sf_iskw(t, S_RETURN) == 0 {
            pk = rg_pof(i, tok_val[t]);
        }
        let lk = rg_slen(i, t + 2);
        let nk = rg_sc;
        let ss = rg_ss;
        let sw = rg_sw;
        il_kdo(il_kb, il_kn);
        if pk != SF_NONE && lk == 2 && nk < np && ss >= 1 && ss <= RG_SMAX {
            w_lget(nk);
            w_i64c(SF_ADDR_TOP / ss + 1);
            wf_b(0x5a);
            w_trap_if();
        }
        let st = 4;
        if sw == 3 {
            st = 6;
        }
        t = t + st;
    }
    return 0;
}

// ---- the runtime helpers (hand-written bodies) ----

// One helper's body done: end, and its nloc extra locals.
fn w_hend(nloc: u64) -> u64 {
    wf_b(0x0b);
    wm_body(nloc);
    return 0;
}

// syscall6's mmap at local 7, len local 2: anonymous (flags local 4 has
// MAP_ANONYMOUS) zeroed, else read from the file (fd local 5, offset
// local 6) with pread; in wasm-tf a file mapping traps.
fn w_mapfill() -> u64 {
    w_flag(4, 32);
    wf_b2(0x04, 0x40);
    w_lget(7);
    wf_b(0xa7);
    wf_b2(0x41, 0);
    w_lget(2);
    wf_b(0xa7);
    wf_b(0xfc);
    wf_u(11);
    wf_b(0);
    wf_b(0x05);
    if w_tf {
        wf_b(0x00);
    } else {
        w_i64c(17);
        w_lget(5);
        w_lget(7);
        w_lget(2);
        w_lget(6);
        w_i64c(0);
        w_i64c(0);
        w_callf(WI_SYS6);
        wf_b(0x1a);
    }
    wf_b(0x0b);
    return 0;
}

// The test host's pseudo-syscall k (1002 an mmap, 1003 the arena carved)
// with local l's bytes and what is left of the heap: tests/wasm/run.mjs
// lists them under TL_WASM_TRACE=2 (a static memory budget's ledger).
fn w_note(k: u64, l: u64) -> u64 {
    if w_tf {
        return 0;
    }
    w_i64c(k);
    w_lget(l);
    w_gget(WG_HTOP);
    w_gget(WG_HEAP);
    wf_b(0x7d);
    w_i64c(0);
    w_i64c(0);
    w_i64c(0);
    w_i64c(0);
    w_callf(WI_SYS6);
    wf_b(0x1a);
    return 0;
}

// The i32 on the stack: the heap cannot give local l's bytes, a trap;
// first the test host's pseudo-syscall 1000 (len, what is left), which
// tests/wasm/run.mjs reports under TL_WASM_TRACE=1.
fn w_nomem(l: u64) -> u64 {
    wf_b2(0x04, 0x40);
    if w_tf == 0 {
        w_i64c(1000);
        w_lget(l);
        w_gget(WG_HTOP);
        w_gget(WG_HEAP);
        wf_b(0x7d);
        w_i64c(0);
        w_i64c(0);
        w_i64c(0);
        w_i64c(0);
        w_callf(WI_SYS6);
        wf_b(0x1a);
    }
    wf_b(0x00);
    wf_b(0x0b);
    return 0;
}

// (local l & m) != 0, an i32
fn w_flag(l: u64, m: u64) -> u64 {
    w_lget(l);
    w_i64c(m);
    wf_b(0x83);
    wf_b(0x50);
    wf_b(0x45);
    return 0;
}

// x op y for helpers: local.get x; local.get y; op
@total fn w_l2(x: u64, y: u64, op: u64) -> u64 {
    w_lget(x);
    w_lget(y);
    wf_b(op);
    return 0;
}

fn w_helpers() -> u64 {
    // mulc(a, b): a * b, a carry traps
    w_l2(0, 1, 0x84);
    w_i64c(32);
    wf_b(0x88);
    wf_b(0x50);
    wf_b2(0x04, 0x7e);
    w_l2(0, 1, 0x7e);
    wf_b(0x05);
    w_lget(1);
    wf_b(0x50);
    wf_b2(0x04, 0x7e);
    w_i64c(0);
    wf_b(0x05);
    w_lget(0);
    w_i64c(18446744073709551615);
    w_lget(1);
    wf_b(0x80);
    wf_b(0x56);
    w_trap_if();
    w_l2(0, 1, 0x7e);
    wf_b(0x0b);
    wf_b(0x0b);
    w_hend(0);
    // mulhi(a, b): the high word of a * b (2 alo, 3 ahi, 4 blo, 5 bhi, 6 lh, 7 hl, 8 mid)
    w_lget(0);
    w_i64c(4294967295);
    wf_b(0x83);
    w_lset(2);
    w_lget(0);
    w_i64c(32);
    wf_b(0x88);
    w_lset(3);
    w_lget(1);
    w_i64c(4294967295);
    wf_b(0x83);
    w_lset(4);
    w_lget(1);
    w_i64c(32);
    wf_b(0x88);
    w_lset(5);
    w_l2(2, 5, 0x7e);
    w_lset(6);
    w_l2(3, 4, 0x7e);
    w_lset(7);
    w_l2(2, 4, 0x7e);
    w_i64c(32);
    wf_b(0x88);
    w_lget(6);
    w_i64c(4294967295);
    wf_b(0x83);
    wf_b(0x7c);
    w_lget(7);
    w_i64c(4294967295);
    wf_b(0x83);
    wf_b(0x7c);
    w_lset(8);
    w_l2(3, 5, 0x7e);
    w_lget(6);
    w_i64c(32);
    wf_b(0x88);
    wf_b(0x7c);
    w_lget(7);
    w_i64c(32);
    wf_b(0x88);
    wf_b(0x7c);
    w_lget(8);
    w_i64c(32);
    wf_b(0x88);
    wf_b(0x7c);
    w_hend(7);
    // bswap(x) (1 the result)
    let b = 0;
    while b < 8 fuel 8 {
        w_lget(1);
        w_i64c(8);
        wf_b(0x86);
        w_lget(0);
        w_i64c(255);
        wf_b(0x83);
        wf_b(0x84);
        w_lset(1);
        w_lget(0);
        w_i64c(8);
        wf_b(0x88);
        w_lset(0);
        b = b + 1;
    }
    w_lget(1);
    w_hend(1);
    // adc(a, b, c): c > 1 traps; carry = the carry out (3 t, 4 s)
    w_lget(2);
    w_i64c(1);
    wf_b(0x56);
    w_trap_if();
    w_l2(0, 1, 0x7c);
    w_ltee(3);
    w_lget(0);
    wf_b(0x54);
    w_l2(3, 2, 0x7c);
    w_ltee(4);
    w_lget(3);
    wf_b(0x54);
    wf_b(0x72);
    wf_b(0xad);
    w_gset(WG_CARRY);
    w_lget(4);
    w_hend(2);
    // sbb(a, b, c): c > 1 traps; carry = the borrow out (3 d)
    w_lget(2);
    w_i64c(1);
    wf_b(0x56);
    w_trap_if();
    w_l2(0, 1, 0x54);
    w_l2(0, 1, 0x7d);
    w_ltee(3);
    w_lget(2);
    wf_b(0x54);
    wf_b(0x72);
    wf_b(0xad);
    w_gset(WG_CARRY);
    w_l2(3, 2, 0x7d);
    w_hend(1);
    // mmap(len): len 0 traps; whole pages from the heap's bottom, or a trap
    // (1 size, 2 p, 3 end)
    w_lget(0);
    wf_b(0x50);
    w_trap_if();
    w_lget(0);
    w_i64c(4095);
    wf_b(0x7c);
    w_ltee(1);
    w_lget(0);
    wf_b(0x54);
    w_trap_if();
    w_lget(1);
    w_i64c(18446744073709547520);
    wf_b(0x83);
    w_lset(1);
    w_gget(WG_HEAP);
    w_ltee(2);
    w_lget(1);
    wf_b(0x7c);
    w_ltee(3);
    w_lget(2);
    wf_b(0x54);
    w_trap_if();
    w_lget(3);
    w_gget(WG_HTOP);
    wf_b(0x56);
    w_nomem(0);
    w_lget(3);
    w_gset(WG_HEAP);
    w_note(1002, 1);
    w_lget(2);
    w_hend(3);
    // arena(n): n rounded up to 8 (a carry traps); the arena carved at the
    // first call (1 n, 2 size, 3 base / p, 4 end)
    w_lget(0);
    w_i64c(7);
    wf_b(0x7c);
    w_ltee(1);
    w_lget(0);
    wf_b(0x54);
    w_trap_if();
    w_lget(1);
    w_i64c(18446744073709551608);
    wf_b(0x83);
    w_lset(1);
    w_gget(WG_AE);
    wf_b(0x50);
    wf_b2(0x04, 0x40);
    w_gget(WG_ARES);
    w_ltee(2);
    wf_b(0x50);
    wf_b2(0x04, 0x40);
    w_i64c(w_arena_def());
    w_lset(2);
    wf_b(0x0b);
    w_lget(2);
    w_gget(WG_HTOP);
    w_gget(WG_HEAP);
    wf_b(0x7d);
    wf_b(0x56);
    w_trap_if();
    w_gget(WG_HTOP);
    w_lget(2);
    wf_b(0x7d);
    w_i64c(18446744073709547520);
    wf_b(0x83);
    w_ltee(3);
    w_gget(WG_HEAP);
    wf_b(0x54);
    w_trap_if();
    w_lget(3);
    w_gset(WG_AP);
    w_lget(3);
    w_gset(WG_HTOP);
    w_note(1003, 2);
    w_l2(3, 2, 0x7c);
    w_gset(WG_AE);
    wf_b(0x0b);
    w_gget(WG_AP);
    w_ltee(3);
    w_lget(1);
    wf_b(0x7c);
    w_ltee(4);
    w_lget(3);
    wf_b(0x54);
    w_trap_if();
    w_lget(4);
    w_gget(WG_AE);
    wf_b(0x56);
    w_trap_if();
    w_lget(4);
    w_gset(WG_AP);
    w_lget(3);
    w_hend(4);
    // arena_reserve(n): 0 or an arena already carved traps
    w_lget(0);
    wf_b(0x50);
    w_trap_if();
    w_gget(WG_AE);
    wf_b(0x50);
    wf_b(0x45);
    w_trap_if();
    w_lget(0);
    w_gset(WG_ARES);
    w_i64c(0);
    w_hend(0);
    // syscall6(n, a, b, c, d, e, f): mmap from the heap (a hint ignored;
    // MAP_FIXED_NOREPLACE -EEXIST; MAP_FIXED inside the data or what the
    // heap handed out, elsewhere a trap; len 0 or no room -ENOMEM; a file
    // mapping is a private copy read with pread), munmap / mprotect /
    // madvise 0, the rest to the host (7: the mapping)
    w_lget(0);
    w_i64c(9);
    wf_b(0x51);
    wf_b2(0x04, 0x7e);
    w_flag(4, 1048576);
    wf_b2(0x04, 0x7e);
    w_i64c(18446744073709551599);
    wf_b(0x05);
    w_flag(4, 16);
    wf_b2(0x04, 0x7e);
    // a below the data, a + len carrying or past the heap's top: a trap
    w_lget(1);
    w_i64c(W_DATA_BASE);
    wf_b(0x54);
    w_l2(1, 2, 0x7c);
    w_lget(1);
    wf_b(0x54);
    wf_b(0x72);
    w_l2(1, 2, 0x7c);
    w_gget(WG_HEAP);
    wf_b(0x56);
    wf_b(0x72);
    w_trap_if();
    w_lget(1);
    w_lset(7);
    w_mapfill();
    w_lget(1);
    wf_b(0x05);
    w_lget(2);
    wf_b(0x50);
    w_lget(2);
    w_i64c(1099511627776);
    wf_b(0x56);
    wf_b(0x72);
    wf_b2(0x04, 0x7e);
    w_i64c(18446744073709551604);
    wf_b(0x05);
    w_lget(2);
    w_i64c(4095);
    wf_b(0x7c);
    w_i64c(18446744073709547520);
    wf_b(0x83);
    w_gget(WG_HTOP);
    w_gget(WG_HEAP);
    wf_b(0x7d);
    wf_b(0x56);
    wf_b2(0x04, 0x7e);
    w_i64c(18446744073709551604);
    wf_b(0x05);
    w_lget(2);
    w_callh(WH_MMAP);
    w_lset(7);
    w_flag(4, 32);
    wf_b(0x45);
    wf_b2(0x04, 0x40);
    w_mapfill();
    wf_b(0x0b);
    w_lget(7);
    wf_b(0x0b);
    wf_b(0x0b);
    wf_b(0x0b);
    wf_b(0x0b);
    wf_b(0x05);
    w_lget(0);
    w_i64c(11);
    wf_b(0x51);
    w_lget(0);
    w_i64c(10);
    wf_b(0x51);
    wf_b(0x72);
    w_lget(0);
    w_i64c(28);
    wf_b(0x51);
    wf_b(0x72);
    wf_b2(0x04, 0x7e);
    w_i64c(0);
    wf_b(0x05);
    if w_tf {
        wf_b(0x00);
    } else {
        let a = 0;
        while a < 7 fuel 7 {
            w_lget(a);
            a = a + 1;
        }
        w_callf(WI_SYS6);
    }
    wf_b(0x0b);
    wf_b(0x0b);
    w_hend(1);
    // viszero(a, n) (2 i)
    w_vloop(0);
    w_hend(1);
    // veq(a, b, n) (3 i)
    w_vloop(1);
    w_hend(1);
    // exit(v)
    if w_tf {
        wf_b(0x00);
    } else {
        w_i64c(60);
        w_lget(0);
        w_i64c(0);
        w_i64c(0);
        w_i64c(0);
        w_i64c(0);
        w_i64c(0);
        w_callf(WI_SYS6);
        wf_b(0x00);
    }
    w_hend(0);
    // _start: main's result
    w_callf(wf_idx[S_MAIN]);
    w_hend(0);
    return 0;
}

// viszero's (two 0) or veq's (two 1) byte loop: 1 when every byte is 0
// (equal), else 0.
fn w_vloop(two: u64) -> u64 {
    let li = 2;
    let ln = 1;
    if two {
        li = 3;
        ln = 2;
    }
    wf_b2(0x02, 0x40);
    wf_b2(0x03, 0x40);
    w_l2(li, ln, 0x5a);
    wf_b2(0x0d, 1);
    w_l2(0, li, 0x7c);
    wf_b(0xa7);
    w_mem(0x31, 0);
    if two {
        w_l2(1, li, 0x7c);
        wf_b(0xa7);
        w_mem(0x31, 0);
        wf_b(0x52);
    } else {
        wf_b(0x50);
        wf_b(0x45);
    }
    wf_b2(0x04, 0x40);
    w_i64c(0);
    wf_b(0x0f);
    wf_b(0x0b);
    w_lget(li);
    w_i64c(1);
    wf_b(0x7c);
    w_lset(li);
    wf_b2(0x0c, 0);
    wf_b(0x0b);
    wf_b(0x0b);
    w_i64c(1);
    return 0;
}

// The helpers' parameter counts.
@total fn w_hnp(h: u64) -> u64 {
    if h == WH_MULC || h == WH_MULHI || h == WH_VISZ {
        return 2;
    }
    if h == WH_ADC || h == WH_SBB || h == WH_VEQ {
        return 3;
    }
    if h == WH_SYS6 {
        return 7;
    }
    if h == WH_START {
        return 0;
    }
    return 1;
}

// ---- memory ----

var w_heap: u64;
var w_msize: u64;

// x rounded up to a multiple of m (a power of two up to 2^16), x below 2^40.
@total fn w_round(x: u64, m: u64) -> u64 {
    if m == 0 || m > 65536 || x > 1099511627776 {
        fail_at(1, 0);
    }
    return (x + m - 1) / m * m;
}

// The heap's start and the memory's size.
fn w_layout() -> u64 {
    let de = W_DATA_BASE + data_size;
    if data_size >= W_MEM_MAX || de >= W_MEM_MAX {
        t0_fail(240);
    }
    w_heap = w_round(de, 65536);
    if w_mem_mb != 0 {
        if w_mem_mb > 4096 {
            t0_fail(241);
        }
        w_msize = w_mem_mb << 20;
    } else {
        w_msize = W_MEM_DEF;
    }
    if w_msize > W_MEM_MAX || w_heap > w_msize {
        t0_fail(241);
    }
    return 0;
}

// The arena's size when arena_reserve did not set one.
fn w_arena_def() -> u64 {
    if w_arena_mb != 0 {
        if w_arena_mb > 4096 {
            t0_fail(241);
        }
        return w_arena_mb << 20;
    }
    return W_ARENA_DEF;
}

// ---- the module ----

// The type of k i64 parameters (and an i64 result) into wb_s.
@total fn w_ty_of(np: u64) -> u64 {
    if np >= W_TY_MAX {
        t0_fail(242);
    }
    ws_u(np);
    return 0;
}

fn w_program() -> u64 {
    w_layout();
    w_nsys = W_NSYS;
    if w_tf {
        w_nsys = 0;
    }
    w_nimp = 0;
    w_ndef = 0;
    w_maxnp = 7;
    let i = 0;
    while i < n_fl fuel MAX_FN {
        let s = fl_sym[i];
        if s >= SYM_CAP {
            fail_at(1, 0);
        }
        let np = md_np(s);
        if np > w_maxnp {
            w_maxnp = np;
        }
        if wx_import_of(s) != 0 {
            if w_nimp == MAX_FN {
                t0_lim(7);
            }
            wf_idx[s] = w_nsys + w_nimp;
            w_nimp = w_nimp + 1;
        }
        i = i + 1;
    }
    if w_maxnp >= W_TY_MAX {
        t0_fail(242);
    }
    w_hbase = w_nsys + w_nimp;
    i = 0;
    while i < n_fl fuel MAX_FN {
        let s = fl_sym[i];
        if s >= SYM_CAP || w_hbase > 1048576 {
            fail_at(1, 0);
        }
        if w_ndef == MAX_FN {
            t0_lim(7);
        }
        if wx_import_of(s) == 0 {
            wf_idx[s] = w_hbase + W_NH + w_ndef;
            w_ndef = w_ndef + 1;
        }
        i = i + 1;
    }
    // the code: the helpers, then the functions
    wb_fn = 0;
    wb_csn = 0;
    w_sbase = 0;
    w_helpers();
    i = 0;
    while i < n_fl fuel MAX_FN {
        if wx_import_of(fl_sym[i]) == 0 {
            w_func(i);
        }
        i = i + 1;
    }
    // the preamble
    put(0);
    put(0x61);
    put(0x73);
    put(0x6d);
    put(1);
    put(0);
    put(0);
    put(0);
    // types: k i64s -> i64, k = 0 .. w_maxnp
    wb_sn = 0;
    ws_u(w_maxnp + 1);
    let k = 0;
    while k <= w_maxnp fuel W_TY_MAX {
        ws_b(0x60);
        ws_u(k);
        let j = 0;
        while j < k fuel W_TY_MAX {
            ws_b(0x7e);
            j = j + 1;
        }
        ws_b(1);
        ws_b(0x7e);
        k = k + 1;
    }
    wm_sec(1);
    // imports (wasm-tf: the memory too, tf.memory, which the host owns
    // and re-instantiates into after a rollback: TEMPOFLARE.md)
    let nmi = 0;
    if w_tf {
        nmi = 1;
    }
    ws_u(w_nsys + w_nimp + nmi);
    if w_tf == 0 {
        w_imp_sys(8, 7);
        w_imp_sys(4, 0);
        w_imp_sys(4, 3);
        w_imp_sys(5, 0);
    }
    i = 0;
    while i < n_fl fuel MAX_FN {
        let s = fl_sym[i];
        if s >= SYM_CAP {
            fail_at(1, 0);
        }
        if wx_import_of(s) != 0 {
            wx_name(wx_im[s]);
            wx_name(wx_in[s]);
            ws_b(0);
            w_ty_of(md_np(s));
        }
        i = i + 1;
    }
    if w_tf {
        ws_name_lit(36, 2);
        ws_name_lit(0, 6);
        ws_b(2);
        ws_b(1);
        ws_u(w_msize >> 16);
        ws_u(w_msize >> 16);
    }
    wm_sec(2);
    // functions
    ws_u(W_NH + w_ndef);
    let h = 0;
    while h < W_NH fuel W_NH {
        w_ty_of(w_hnp(h));
        h = h + 1;
    }
    i = 0;
    while i < n_fl fuel MAX_FN {
        let s = fl_sym[i];
        if wx_import_of(s) == 0 {
            w_ty_of(md_np(s));
        }
        i = i + 1;
    }
    wm_sec(3);
    // memory: min = max (wasm-tf imports it instead)
    if w_tf == 0 {
        ws_u(1);
        ws_b(1);
        ws_u(w_msize >> 16);
        ws_u(w_msize >> 16);
        wm_sec(5);
    }
    // globals: depth, carry, heap, heap top, arena p, arena end, reserve
    ws_u(W_NG);
    let g = 0;
    while g < W_NG fuel W_NG {
        ws_b(0x7e);
        ws_b(1);
        ws_b(0x42);
        if g == WG_HEAP {
            ws_s(w_heap);
        } else if g == WG_HTOP {
            ws_s(w_msize);
        } else {
            ws_s(0);
        }
        ws_b(0x0b);
        g = g + 1;
    }
    wm_sec(6);
    // exports: memory, _start, every @export
    let ne = 0;
    i = 0;
    while i < n_fl fuel MAX_FN {
        let s = fl_sym[i];
        if s >= SYM_CAP {
            fail_at(1, 0);
        }
        if wx_ex[s] != 0 {
            ne = ne + 1;
        }
        i = i + 1;
    }
    ws_u(2 + ne);
    ws_name_lit(0, 6);
    ws_b(2);
    ws_u(0);
    ws_name_lit(6, 6);
    ws_b(0);
    ws_u(w_hbase + WH_START);
    i = 0;
    while i < n_fl fuel MAX_FN {
        let s = fl_sym[i];
        if s >= SYM_CAP {
            fail_at(1, 0);
        }
        if wx_ex[s] != 0 {
            wx_name(wx_ex[s]);
            ws_b(0);
            ws_u(wf_idx[s]);
        }
        i = i + 1;
    }
    wm_sec(7);
    wm_code(W_NH + w_ndef);
    // data: the initialized bytes at W_DATA_BASE
    let dl = elf_data_len;
    if dl > ELF_DATA_CAP {
        fail_at(1, 0);
    }
    put(11);
    let body = 1 + 1 + 1 + wm_ulen(W_DATA_BASE) + 1 + wm_ulen(dl) + dl;
    wm_u(body);
    put(1);
    put(0);
    put(0x41);
    wm_u(W_DATA_BASE);
    put(0x0b);
    wm_u(dl);
    let d = 0;
    while d < dl fuel ELF_DATA_CAP {
        put(elf_data[d]);
        d = d + 1;
    }
    w_names_sec();
    return 0;
}

// The "name" custom section: each function's name (traps then name the
// tl0 functions on the stack).
fn w_names_sec() -> u64 {
    wb_sn = 0;
    ws_u(4);
    ws_b('n');
    ws_b('a');
    ws_b('m');
    ws_b('e');
    ws_b(1);
    // the function names subsection, its size unknown yet: built after
    // the 6 bytes, then moved (wb_s holds it; its length goes first)
    let hd = wb_sn;
    let i = 0;
    let n = 0;
    while i < n_fl fuel MAX_FN {
        if fl_sym[i] < SYM_CAP {
            n = n + 1;
        }
        i = i + 1;
    }
    let body0 = wb_sn;
    ws_u(n);
    i = 0;
    while i < n_fl fuel MAX_FN {
        let s = fl_sym[i];
        if s < SYM_CAP {
            ws_u(wf_idx[s]);
            let ln = sym_len[s];
            let st = sym_start[s];
            if ln > 4096 || st > POOL_CAP {
                fail_at(1, 0);
            }
            ws_u(ln);
            let k = 0;
            while k < ln fuel 4096 {
                let q = st + k;
                if q >= POOL_CAP {
                    fail_at(1, 0);
                }
                ws_b(sym_pool[q]);
                k = k + 1;
            }
        }
        i = i + 1;
    }
    if wb_sn < body0 {
        fail_at(1, 0);
    }
    let bl = wb_sn - body0;
    // out: id 0, the section's size, then "name", 1, the subsection's size, its body
    put(0);
    wm_u(hd + wm_ulen(bl) + bl);
    let j = 0;
    while j < hd && j < WB_S_CAP fuel WB_S_CAP {
        put(wb_s[j]);
        j = j + 1;
    }
    wm_u(bl);
    j = body0;
    while j < wb_sn && j < WB_S_CAP fuel WB_S_CAP {
        put(wb_s[j]);
        j = j + 1;
    }
    wb_sn = 0;
    return 0;
}

// sys import: name at w_names[o..o + n), type np (sys is w_names[12..15))
fn w_imp_sys(n: u64, np: u64) -> u64 {
    ws_name_lit(12, 3);
    if n == 8 {
        ws_name_lit(15, 8);
    } else if np == 0 && n == 4 {
        ws_name_lit(23, 4);
    } else if n == 4 {
        ws_name_lit(27, 4);
    } else {
        ws_name_lit(31, 5);
    }
    ws_b(0);
    w_ty_of(np);
    return 0;
}

// tlc build0 wasm (tf 0) or wasm-tf (tf 1): the program on stdin, its
// wasm module on stdout.
fn tl0c_wasm(tf: u64) -> u64 {
    w_tf = tf;
    w_target = 1;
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
    // the x86 code too, discarded: every program build0 rejects (its @insns
    // budgets, tl0c/cost.tl, and gen.tl's own limits) wasm rejects alike
    gen_program();
    ic_check();
    asm_reset();
    w_program();
    flush();
    return 0;
}
@halts("the compiler: a bad program or a full table stops it with its error code");
