// tl0c code generator: pass 2 of the tl0 compiler, a port of Gen in
// src/tl0/mod.rs (program, runtime, func, block, stmt, place, expr, call)
// emitting the same bytes through x86.tl's stage0 forms.
//
// stage0's code generator is syntax-directed (every construct's code is
// its parts' code in source order around fixed glue), so pass 2 compiles
// each body while it parses it, with no AST. The one place stage0's code
// depends on more than what precedes it is a name or place expression,
// which compiles differently as a value, as an assignment target and as
// the base of a[i] or s.f. So an expression's parse returns a lazy result:
//   K_VAL    the value is in rax (its code is emitted);
//   K_NAME   a bare name r_sym, nothing emitted yet;
//   K_PLACE  rax holds the address of a place of type r_ty (the code up to
//            stage0's place() is emitted, the load is not).
// gen_value finishes either as stage0's expr() would, gen_to_place as its
// place() would, and an assignment uses the K_NAME / K_PLACE directly.
// A while loop's fuel follows its condition in the source but its counter
// is set up before the condition's code, so it is found by scanning ahead
// to the first fuel keyword (which cannot appear inside an expression).

const K_VAL = 0;
const T0_K_NAME = 1;
const K_PLACE = 2;
const MAX_LOC = 65536;
// Token limits as one token, for loop conditions the checker reads.
const T0_TOK1 = MAX_TOK - 1;
const T0_TOK2 = MAX_TOK - 2;
const MAX_LOOPS = 65536;
const T0_ARENA_SIZE = 17179869184;

var r_sym: u64;
// The code length right after the last comparison's movzx, and its cc.
var t0_cc_end: u64;
var t0_cc: u64;
// The code length right after the last store of rax to a local, and the
// local's displacement: a load of that local right there is dropped when
// no label was bound there (rax still holds it).
var t0_st_end: u64;
var t0_st_d: u64;
var r_ty: u64;

// Every rewind of the code (a peephole dropping code it just emitted, pass
// 1's code dropped before pass 2) goes through here: asm_len goes back to l
// and cost.tl's events recorded past l (an inlined body's end, a return's
// jmp and its event, ...) move back to l with it (ic_rewind), so each event
// stays at an instruction boundary of the code that remains, in order. The
// code is the same as without events; cost.tl checks the events against it
// (ic_align, error 138).
@total fn t0_rewind(l: u64) -> u64 {
    if l > asm_len {
        fail_at(1, 0);
    }
    ic_rewind(l);
    asm_len = l;
    return 0;
}

// ---- code layout (tl0c/target_zen4.tl, "code layout") ----
// t0_lay[k], k = T0_LAY_FN, T0_LAY_LOOP, T0_LAY_PAD: the option's value + 1
// when tlc build0's environment gave it (tlc.tl tlc_env_layout), else 0
// and the target's default.
const T0_LAY_FN = 0;
const T0_LAY_LOOP = 1;
const T0_LAY_PAD = 2;
const T0_LAY_N = 3;
const T0_PAD_MAX = 65536;
var t0_lay: [u64; 4];

// Set option k to v: 1, or 0 when v is not a value it takes (an alignment
// 0 or a power of two from 2 to 4096, a pad at most T0_PAD_MAX bytes).
@total fn t0_lay_set(k: u64, v: u64) -> u64 {
    if k >= T0_LAY_N {
        return 0;
    }
    if k == T0_LAY_PAD {
        if v > T0_PAD_MAX {
            return 0;
        }
    } else if v != 0 {
        if v < 2 || v > 4096 {
            return 0;
        }
        if (v & (v - 1)) != 0 {
            return 0;
        }
    }
    if v > T0_PAD_MAX {
        return 0;
    }
    t0_lay[k] = v + 1;
    return 1;
}

// Option k's value: given, else d.
@total fn t0_lay_get(k: u64, d: u64) -> u64 {
    if k >= T0_LAY_N {
        fail_at(1, 0);
    }
    let x = t0_lay[k];
    if x == 0 {
        return d;
    }
    return x - 1;
}

// One NOP of n bytes, 1 <= n <= TZ_NOP_MAX: 90; 0f 1f 00; 0f 1f 40 00;
// 0f 1f 44 00 00; 0f 1f 80 disp32; 0f 1f 84 00 disp32; the 2, 6, 9, 10
// and 11 byte forms with 66 prefixes ahead of the 1, 5 and 8 byte ones.
@total fn t0_nop(n: u64) -> u64 {
    if n == 0 || n > TZ_NOP_MAX {
        fail_at(1, 0);
    }
    let p = 0;
    let m = n;
    if n >= 9 {
        p = n - 8;
        m = 8;
    } else if n == 2 {
        p = 1;
        m = 1;
    } else if n == 6 {
        p = 1;
        m = 5;
    }
    let i = 0;
    while i < p && i < 3 fuel 3 {
        asm_byte(0x66);
        i = i + 1;
    }
    if m == 1 {
        asm_byte(0x90);
        return 0;
    }
    asm_byte(0x0f);
    asm_byte(0x1f);
    if m == 3 {
        asm_byte(0x00);
    } else if m == 4 {
        asm_byte(0x40);
        asm_byte(0x00);
    } else if m == 5 {
        asm_byte(0x44);
        asm_byte(0x00);
        asm_byte(0x00);
    } else if m == 7 {
        asm_byte(0x80);
        asm_u32(0);
    } else {
        asm_byte(0x84);
        asm_byte(0x00);
        asm_u32(0);
    }
    return 0;
}

// n bytes of NOPs, the longest first. Emitted before a label is bound
// (never between an instruction and a peephole that looks back at it: the
// bind after them stops those), and each NOP is whole, so cost.tl's events
// stay on instruction boundaries (ic_align); cost.tl counts them as
// nothing (ic_padnop).
@total fn t0_pad(n: u64) -> u64 {
    if n > T0_PAD_MAX {
        fail_at(1, 0);
    }
    let q = n / TZ_NOP_MAX;
    let i = 0;
    while i < q fuel T0_PAD_MAX {
        t0_nop(TZ_NOP_MAX);
        i = i + 1;
    }
    let r = n % TZ_NOP_MAX;
    if r != 0 {
        t0_nop(r);
    }
    return 0;
}

// Pad to a multiple of a (0: none; else a power of two up to 4096) in the
// code's address: the code starts at ELF_TEXT_BASE + ELF_HDR (elf.tl), a
// multiple of 16 only.
@total fn t0_align(a: u64) -> u64 {
    if a == 0 {
        return 0;
    }
    if a > 4096 {
        fail_at(1, 0);
    }
    t0_pad(wsub(0, ELF_HDR + asm_len) & (a - 1));
    return 0;
}

var t0_g_trap: u64;
var g_ret: u64;
// A leaf (a function whose body, inlined bodies included, makes no call
// and reads no calldepth()): pass 1 notes any call in t0_ncall, and pass 2
// gives a leaf the depth check alone (t0_leaf), without the increment and
// the epilogue's decrement: the same trap at the same depth.
var t0_ncall: u64;
var t0_leaf: u64;
// The inlined calls' depth guards: r10 holds the same depth all through a
// function's body (a real call gives it back), so pass 1 notes the deepest
// inline level a guard asks for (t0_ilx) and pass 2 folds them all into the
// prologue's compare (t0_depth_guard, il_guard emits none then): a call at
// the depth limit traps at its entry instead of at the inlined call, never
// deeper. ~42k guards were 5% of the follower's instructions.
var t0_ilx: u64;
var t0_ilh: u64;              // pass 2: the guards are in the prologue
var l_arena: u64;
var l_mmap: u64;
var l_argv: u64;

// Locals in scope (symbol, frame displacement as an i32), newest last.
var loc_sym: [u64; MAX_LOC];
var loc_disp: [u64; MAX_LOC];
@capacity(MAX_LOC, fatal) var n_loc: u64;
var n_slots: u64;
var max_slots: u64;
// Enclosing loops innermost last: continue target (head), break target.
var loop_head: [u64; MAX_LOOPS];
var loop_end: [u64; MAX_LOOPS];
@capacity(MAX_LOOPS, fatal) var n_loops: u64;

// A local's displacement + 1, or 0 when s is not a local.
@total fn gen_local(s: u64) -> u64 {
    let i = n_loc;
    if i > MAX_LOC {
        fail_at(1, 0);
    }
    let k = 0;
    while k < MAX_LOC && i > il_lb && i <= MAX_LOC fuel MAX_LOC {
        k = k + 1;
        i = i - 1;
        if loc_sym[i] == s {
            let d = loc_disp[i];
            if d >= T0_U64_MAX {
                fail_at(1, 0);
            }
            return d + 1;
        }
    }
    return 0;
}

@total fn gen_push_local(s: u64, d: u64) -> u64 {
    if n_loc == MAX_LOC {
        t0_lim(10);
    }
    loc_sym[n_loc] = s;
    loc_disp[n_loc] = d;
    n_loc = n_loc + 1;
    return 0;
}

// rt_vars + k (the runtime's words lie in the data segment).
@total fn t0_rt_at(k: u64) -> u64 {
    let r = rt_vars;
    if r >= T0_DATA_BASE + T0_MAX_DATA || k > 4096 {
        fail_at(1, 0);
    }
    return r + k;
}

// x86-64 frame slots are 8 bytes: past this count 8 * n would wrap.
const T0_SLOT_MAX = 2305843009213693951;

@total fn gen_slot() -> u64 {
    let ns = n_slots;
    if ns >= T0_SLOT_MAX {
        fail_at(1, 0);
    }
    let n1 = ns + 1;
    n_slots = n1;
    if n1 > max_slots {
        max_slots = n1;
    }
    if n1 < RC_SLOTS {
        rc_new[n1] = 1;
    }
    return asm_neg32(8 * n1);
}

// ---- locals in registers ----
// Each function is compiled twice. The first pass (rc_mode 1) only counts
// the accesses to every frame slot and parameter, weighted by loop depth;
// its code is thrown away (asm_len, labels and fixups rewound). The second
// keeps the RC_NREG hottest of them in rbx, r12-r15, r8, r9, r11 for the
// whole function: saved to extra frame slots after the prologue and restored
// at the ret label, parameters loaded once. tl0 locals have no address and
// calls cannot reach the caller's frame, so a local never needs writing
// back; tl0c functions save what they use, syscalls keep these registers,
// and call2 (foreign code) is wrapped in push/pop. Every place that touched
// a local's [rbp + disp32] goes through t0_loc_*.

const RC_SLOTS = 8192;
const RC_N = 8448;
const RC_NREG = TZ_RC_NREG;     // tl0c/target_zen4.tl
var rc_mode: u64;
var rc_cnt: [u64; RC_N];
var rc_reg: [u8; RC_N];
var rc_list: [u64; RC_N];
var rc_n: u64;
var rc_used: [u64; 16];
@capacity(RC_NREG, drop) var rc_nused: u64;
// Pass 2: the frame slots pass 1 found; the saved registers go after them.
var rc_save_base: u64;

// Live ranges. Pass 1 numbers the counted accesses in source order (rc_t,
// from 1; the parameters are live from 0) and keeps each counter's first
// and last (rc_s, rc_e) and the key of every access (rc_seq). Code order is
// execution order but for a loop's back edge, so a counter that is touched
// inside a loop and also before or after it is live over the whole loop
// (rc_lps/rc_lpe: each loop's first and last access number, innermost
// closed first). rc_assign then gives the hottest counters registers by
// weight, a register shared by counters whose ranges are disjoint. Pass 2
// checks that it makes as many accesses, each to the same counter wherever
// either side's counter has a register (a register parameter left in memory
// moves to a slot of its own in pass 2), rc_bad otherwise or when a table
// fills, and gen_func then compiles the function
// again with rc_assign1: the RC_NREG hottest, each in a register of its own
// for the whole function.
const RC_SEQ = 262144;
const RC_LP = 16384;
const RC_CAND = 1024;
var rc_lr: u64;
// The function's parameter count (rc_assign: stack parameters).
var rc_np: u64;
var rc_bad: u64;
var rc_t: u64;
// Ranges: a frame slot holds one variable at a time, and each variable is
// written first (gen_slot marks the slot rc_new until its first access), so
// the first access after gen_slot starts a new range of that counter: key
// rc_rk, accesses rc_rs to rc_re, weight rc_rw, register rc_rr (+ 1). A
// parameter has one range, from 0. rc_cur is a counter's latest range + 1,
// rc_tr the range of every access, which pass 2 reads back.
const RC_RG = 65536;
var rc_seq: [u64; RC_SEQ];
var rc_tr: [u64; RC_SEQ];
var rc_cur: [u64; RC_N];
var rc_new: [u8; RC_N];
var rc_rk: [u64; RC_RG];
var rc_rs: [u64; RC_RG];
var rc_re: [u64; RC_RG];
var rc_rw: [u64; RC_RG];
var rc_rr: [u8; RC_RG];
@capacity(RC_RG, drop) var rc_nrg: u64;
// Statements: code may keep a local's register past the local's last
// access within one statement (t0_store computes the value after a lea
// whose index is that register), so a range lives to the end of the
// innermost statement (not an if or while) holding its last access: rc_ts
// is the statement of every access (0 none), rc_se its last access.
const RC_ST = 262144;
var rc_ts: [u64; RC_SEQ];
var rc_se: [u64; RC_ST];
var rc_cs: u64;
@capacity(RC_ST, drop) var rc_nst: u64;
var rc_lps: [u64; RC_LP];
var rc_lpe: [u64; RC_LP];
@capacity(RC_LP, drop) var rc_nlp: u64;
// rc_assign's candidates, hottest first, and the register each got (+ 1).
var rc_cand: [u64; RC_CAND];
@capacity(RC_CAND, drop) var rc_ncand: u64;

// rsi and rdi. No caller keeps a local in them across a call, so a callee
// uses them unsaved. Pass 1 notes every call point: a call that returns
// (rc_cpk 1, at access number rc_cpt, weighted like an access) and the
// span of an intrinsic that writes them, syscall arguments included
// (rc_cpk 2, from rc_cpt to rc_cpe). A counter can take rsi or rdi when its
// range holds no such span and no call with arguments on the stack (2 too),
// and fewer weighted calls than half its weight: pass 2 pushes the register
// right before each such call its range crosses, and pops it after. A call
// of a function that never returns (rc_noret) is no call point.
const RC_CP = 65536;
var rc_cpt: [u64; RC_CP];
var rc_cpe: [u64; RC_CP];
var rc_cpk: [u64; RC_CP];
var rc_cpw: [u64; RC_CP];
@capacity(RC_CP, drop) var rc_ncp: u64;
// Per symbol: 0 not looked at, 1 the function may return, 2 it never does.
var rc_nr: [u8; SYM_CAP];

// The counter index of displacement d (slots 1.., then parameters), or RC_N.
@total fn rc_key(d: u64) -> u64 {
    if d >= 0x80000000 {
        if d > 0x100000000 {
            fail_at(1, 0);
        }
        let k = (0x100000000 - d) / 8;
        if k < RC_SLOTS {
            return k;
        }
        return RC_N;
    }
    if d < 16 {
        fail_at(1, 0);
    }
    let k = (d - 16) / 8;
    if k < RC_N - RC_SLOTS {
        return RC_SLOTS + k;
    }
    return RC_N;
}

// The register (number + 1) holding the local at d, or 0 (counts it in the
// first pass).
@total fn rc_use(d: u64) -> u64 {
    let k = rc_key(d);
    if k == RC_N {
        return 0;
    }
    let t = rc_t;
    if t >= RC_SEQ {
        rc_bad = 1;
        if rc_mode == 1 || rc_lr {
            return 0;
        }
        return rc_reg[k];
    }
    if rc_mode != 1 {
        if rc_lr == 0 {
            return rc_reg[k];
        }
        rc_t = t + 1;
        let g = rc_tr[t];
        if g >= RC_RG {
            fail_at(1, 0);
        }
        let r = rc_rr[g];
        if rc_seq[t] != k {
            // the same access to another slot: only a parameter of pass 1
            // left in memory, moved to a slot of its own
            if r != 0 {
                rc_bad = 1;
            }
            return 0;
        }
        return r;
    }
    // TZ_LOOP_W_LOG2 per enclosing loop (tl0c/target_zen4.tl)
    let sh = n_loops * TZ_LOOP_W_LOG2;
    if sh > TZ_LOOP_W_CAP {
        sh = TZ_LOOP_W_CAP;
    }
    let w = 1 << sh;
    if rc_cnt[k] == 0 {
        let n = rc_n;
        if n >= RC_N {
            fail_at(1, 0);
        }
        rc_list[n] = k;
        rc_n = n + 1;
    }
    let c = rc_cnt[k];
    if c >= SF_INF {
        fail_at(1, 0);
    }
    rc_cnt[k] = c + w;
    let g = rc_cur[k];
    if g == 0 || rc_new[k] != 0 {
        let n = rc_nrg;
        if n >= RC_RG {
            rc_bad = 1;
            return 0;
        }
        rc_rk[n] = k;
        rc_rs[n] = 2 * t;
        if k >= RC_SLOTS {
            rc_rs[n] = 0;
        }
        rc_rw[n] = 0;
        rc_rr[n] = 0;
        rc_nrg = n + 1;
        rc_cur[k] = n + 1;
        rc_new[k] = 0;
        g = n + 1;
    }
    g = g - 1;
    if g >= RC_RG {
        fail_at(1, 0);
    }
    rc_re[g] = 2 * t;
    let rw = rc_rw[g];
    if rw >= SF_INF {
        fail_at(1, 0);
    }
    rc_rw[g] = rw + w;
    rc_seq[t] = k;
    rc_tr[t] = g;
    rc_ts[t] = rc_cs;
    rc_t = t + 1;
    return 0;
}

// Pass 1: a statement opens (returns the enclosing one, for rc_stmt_close).
@total fn rc_stmt_open() -> u64 {
    let c = rc_cs;
    if rc_mode != 1 {
        return c;
    }
    let n = rc_nst;
    if n >= RC_ST {
        rc_bad = 1;
        return c;
    }
    rc_se[n] = 0;
    rc_nst = n + 1;
    rc_cs = n;
    return c;
}
@total fn rc_stmt_close(c: u64) -> u64 {
    if rc_mode != 1 {
        return 0;
    }
    let n = rc_cs;
    if n < RC_ST && rc_t > 0 && rc_t < RC_SEQ {
        rc_se[n] = 2 * rc_t - 1;
    }
    rc_cs = c;
    return 0;
}

// Pass 1: weight the local at d once more without an access of its own.
@total fn rc_bump(d: u64) -> u64 {
    if rc_mode != 1 {
        return 0;
    }
    let k = rc_key(d);
    if k == RC_N {
        return 0;
    }
    let sh = n_loops * TZ_LOOP_W_LOG2;
    if sh > TZ_LOOP_W_CAP {
        sh = TZ_LOOP_W_CAP;
    }
    let c = rc_cnt[k];
    if c == 0 || c >= SF_INF {
        return 0;
    }
    rc_cnt[k] = c + (1 << sh);
    let g = rc_cur[k];
    if g == 0 || g > RC_RG {
        return 0;
    }
    let rw = rc_rw[g - 1];
    if rw >= SF_INF {
        fail_at(1, 0);
    }
    rc_rw[g - 1] = rw + (1 << sh);
    return 0;
}

// The last instruction when it only loads rax (from t0_lt_at to t0_lt_end):
// kind 1 mov rax, [ea] and 4 movzx eax, byte [ea] (t0_lt_b, _i, _s, _d as
// t0_ea_emit takes them; [rax] is base 0), 3 mov rax, register t0_lt_b,
// 6 mov rax, [rbp + t0_lt_d], 5 lea rax, [ea] (t0_lx_emit). A local in a register stored right after
// takes the load itself (t0_lt_to): mov r, [ea] instead of mov rax, [ea];
// mov r, rax.
var t0_lt_end: u64;
var t0_lt_at: u64;
var t0_lt_k: u64;
var t0_lt_b: u64;
var t0_lt_i: u64;
var t0_lt_s: u64;
var t0_lt_d: u64;
// A chain after that load: single instructions that compute in rax, each
// reported by its emitter with t0_ch_op(at, kind, mo, rd) right after it,
// contiguous from t0_lt_end to t0_ch_end. kind 0: REX.W op with rax in
// ModRM.reg (ModRM at at + mo); 1: rax in ModRM.rm (mod 3); 2: the rax-only
// op rax, imm32 (REX.W, 05 0d 25 2d or 35, imm32); 3: no rax (a jcc to the
// trap, say). rd: the registers it reads besides rax, as a mask. A store
// into a register local r that reads none of them redoes the load and the
// chain in r (t0_lt_to): mov r, X; op r, Y instead of mov rax, X; op rax, Y;
// mov r, rax.
const T0_CH_N = 16;
var t0_ch_s: [u64; T0_CH_N];
var t0_ch_k: [u64; T0_CH_N];
var t0_ch_m: [u64; T0_CH_N];
@capacity(T0_CH_N, drop) var t0_ch_n: u64;
var t0_ch_end: u64;
var t0_ch_rd: u64;
// A hash of the chain's bytes, checked again before it is redone.
var t0_ch_h: u64;
@total fn t0_ch_hash(h0: u64, a: u64, b: u64) -> u64 {
    let h = h0;
    let i = a;
    while i < b && i < ASM_CAP fuel ASM_CAP {
        h = wadd(wmul(h, 31), asm_code[i] + 1);
        i = i + 1;
    }
    return h;
}
var t0_ch_buf: [u8; 256];
var t0_ch_fx: [u64; T0_CH_N];
var t0_ch_fo: [u64; T0_CH_N];
@capacity(T0_CH_N, drop) var t0_ch_nf: u64;
@total fn t0_ch_op(at: u64, kind: u64, mo: u64, rd: u64) -> u64 {
    let n = t0_ch_n;
    if t0_ch_end == 0 || t0_ch_end != at || n >= T0_CH_N || asm_len <= at || at >= ASM_CAP || kind > 3 || mo > 14 {
        t0_ch_end = 0;
        return 0;
    }
    if kind <= 2 && (asm_code[at] & 0xf8) != 0x48 {
        t0_ch_end = 0;
        return 0;
    }
    t0_ch_s[n] = at;
    t0_ch_k[n] = kind;
    t0_ch_m[n] = mo;
    t0_ch_n = n + 1;
    t0_ch_rd = t0_ch_rd | rd;
    t0_ch_h = t0_ch_hash(t0_ch_h, at, asm_len);
    t0_ch_end = asm_len;
    return 0;
}

@total fn t0_lt_note(at: u64, k: u64, b: u64, ix: u64, sc: u64, d: u64) -> u64 {
    t0_ch_n = 0;
    t0_ch_rd = 0;
    t0_ch_h = 0;
    t0_ch_end = asm_len;
    t0_lt_at = at;
    t0_lt_end = asm_len;
    t0_lt_k = k;
    t0_lt_b = b;
    t0_lt_i = ix;
    t0_lt_s = sc;
    t0_lt_d = d;
    return 0;
}

// The noted load (t0_lt_k and its operands) into register r.
@total fn t0_lt_emit(r: u64) -> u64 {
    let k = t0_lt_k;
    if k == 1 {
        t0_ea_emit(1, 0x8b, 0, r, t0_lt_b, t0_lt_i, t0_lt_s, t0_lt_d);
    } else if k == 4 {
        t0_ea_emit(0, 0x0f, 0xb6, r, t0_lt_b, t0_lt_i, t0_lt_s, t0_lt_d);
    } else if k == 5 {
        t0_ea_emit(1, 0x8d, 0, r, t0_lt_b, t0_lt_i, t0_lt_s, t0_lt_d);
    } else if k == 3 {
        if t0_lt_b != r {
            t0_mov_rr(r, t0_lt_b);
        }
    } else {
        asm_rex(1, r, 0);
        asm_byte(0x8b);
        asm_byte(0x85 | ((r & 7) << 3));
        asm_u32(t0_lt_d);
    }
    return 0;
}

// Whether the bytes from t0_lt_at to t0_lt_end are still the noted load
// (code rewound and emitted again can end at the same length): it is
// emitted past the end, compared and dropped.
@total fn t0_lt_same() -> u64 {
    let at = t0_lt_at;
    let e = t0_lt_end;
    let ce = asm_len;
    if at >= e || e > ce || ce >= ASM_CAP - 32 {
        return 0;
    }
    if t0_lt_k == 3 && t0_lt_b == 0 {
        return 0;
    }
    t0_lt_emit(0);
    let n = asm_len;
    t0_rewind(ce);
    if n < ce || n - ce != e - at {
        return 0;
    }
    let j = 0;
    let m = e - at;
    while j < m && j < 32 fuel 32 {
        let q = ce + j;
        let o = at + j;
        if q >= ASM_CAP || o >= ASM_CAP {
            fail_at(1, 0);
        }
        if asm_code[q] != asm_code[o] {
            return 0;
        }
        j = j + 1;
    }
    return m <= 32;
}

// Load the last instruction's source into register r instead of rax, and
// redo the chain after it in r (above), when it is a load t0_lt_note saw and
// no label is bound after its start; 1 if done (rax then holds nothing
// known).
@total fn t0_lt_to(r: u64) -> u64 {
    let e = t0_lt_end;
    let at = t0_lt_at;
    let ce = asm_len;
    if e == 0 || at >= e || r >= 16 || ce >= ASM_CAP || asm_bound_at > at + 1 {
        return 0;
    }
    let nc = 0;
    if e > ce {
        return 0;
    }
    if e != ce {
        nc = t0_ch_n;
        if nc == 0 || nc > T0_CH_N || t0_ch_end != ce || t0_ch_s[0] != e {
            return 0;
        }
        if ce - e > 256 {
            return 0;
        }
        if ((t0_ch_rd >> r) & 1) != 0 {
            return 0;
        }
        if t0_ch_hash(0, e, ce) != t0_ch_h {
            return 0;
        }
    }
    let k = t0_lt_k;
    if k == 1 || k == 4 || k == 5 {
        if t0_lt_b > 16 || t0_lt_i > 16 || t0_lt_s > 3 {
            return 0;
        }
    } else if k == 3 {
        if t0_lt_b >= 16 {
            return 0;
        }
    } else if k != 6 {
        return 0;
    }
    if t0_lt_same() == 0 {
        return 0;
    }
    // the fixups past the load: only in kind 3 instructions of the chain
    t0_ch_nf = 0;
    let j = asm_n_fixups;
    while j > 0 && j <= ASM_MAX_FIXUPS fuel ASM_MAX_FIXUPS {
        let fa = asm_fix_at[j - 1];
        if fa < at {
            break;
        }
        if fa < e || nc == 0 {
            return 0;
        }
        let ok = 0;
        let i = 0;
        while i < nc && i < T0_CH_N fuel T0_CH_N {
            let s0 = t0_ch_s[i];
            let s1 = ce;
            if i + 1 < nc && i + 1 < T0_CH_N {
                s1 = t0_ch_s[i + 1];
            }
            if fa >= s0 && fa < s1 && t0_ch_k[i] == 3 {
                ok = 1;
            }
            i = i + 1;
        }
        let nf = t0_ch_nf;
        if ok == 0 || nf >= T0_CH_N || fa < e {
            return 0;
        }
        t0_ch_fx[nf] = j - 1;
        t0_ch_fo[nf] = fa - e;
        t0_ch_nf = nf + 1;
        j = j - 1;
    }
    // the chain's bytes
    let nb = ce - e;
    let o = 0;
    while o < nb && o < 256 fuel 256 {
        let q = e + o;
        if q >= ASM_CAP {
            fail_at(1, 0);
        }
        t0_ch_buf[o] = asm_code[q];
        o = o + 1;
    }
    t0_rewind(at);
    t0_lt_end = 0;
    t0_ch_end = 0;
    t0_st_end = 0;
    t0_ub_end = 0;
    t0_ea_end = 0;
    t0_cc_end = 0;
    t0_lt_emit(r);
    let i = 0;
    while i < nc && i < T0_CH_N fuel T0_CH_N {
        let si = t0_ch_s[i];
        let sj = ce;
        if i + 1 < nc && i + 1 < T0_CH_N {
            sj = t0_ch_s[i + 1];
        }
        if si < e {
            fail_at(1, 0);
        }
        if sj < si {
            fail_at(1, 0);
        }
        if sj > ce || sj < e {
            fail_at(1, 0);
        }
        let s0 = si - e;
        let s1 = sj - e;
        if s1 > 256 {
            fail_at(1, 0);
        }
        let kd = t0_ch_k[i];
        let mo = t0_ch_m[i];
        let ns = asm_len;
        if kd == 2 {
            // op rax, imm32 -> REX.W(B) 81 /ext r, imm32
            if s0 >= 256 || s1 != s0 + 6 {
                fail_at(1, 0);
            }
            asm_byte(0x48 | (r >> 3));
            asm_byte(0x81);
            asm_byte(0xc0 | (((t0_ch_buf[s0 + 1] >> 3) & 7) << 3) | (r & 7));
            let b2 = s0 + 2;
            while b2 < s1 && b2 < 256 fuel 256 {
                asm_byte(t0_ch_buf[b2]);
                b2 = b2 + 1;
            }
        } else {
            let b2 = s0;
            while b2 < s1 && b2 < 256 fuel 256 {
                let v = t0_ch_buf[b2];
                if kd == 0 && b2 == s0 {
                    v = v | ((r >> 3) << 2);
                } else if kd == 1 && b2 == s0 {
                    v = v | (r >> 3);
                } else if kd == 0 && b2 == s0 + mo {
                    v = (v & 0xc7) | ((r & 7) << 3);
                } else if kd == 1 && b2 == s0 + mo {
                    v = (v & 0xf8) | (r & 7);
                }
                asm_byte(v);
                b2 = b2 + 1;
            }
            // a jump's rel32 moves with it
            let f = 0;
            while f < t0_ch_nf && f < T0_CH_N fuel T0_CH_N {
                let fo = t0_ch_fo[f];
                if fo >= s0 && fo < s1 {
                    let fx = t0_ch_fx[f];
                    if fx >= ASM_MAX_FIXUPS {
                        fail_at(1, 0);
                    }
                    asm_fix_at[fx] = ns + (fo - s0);
                }
                f = f + 1;
            }
        }
        i = i + 1;
    }
    return 1;
}

// rax = the local at d.
@total fn t0_loc_load(d: u64) -> u64 {
    // counted even when rax already holds it, so both passes see the access
    let r = rc_use(d);
    if t0_st_end != 0 && t0_st_end == asm_len && t0_st_d == d && asm_bound_at != asm_len + 1 {
        return 0;
    }
    let at = asm_len;
    if r == 0 {
        asm_frame_load(d);
        t0_lt_note(at, 6, 0, 0, 0, d);
        return 0;
    }
    r = r - 1;
    asm_rex(1, r, 0);
    asm_byte(0x89);
    asm_byte(0xc0 | ((r & 7) << 3));
    t0_rl_end = asm_len;
    t0_rl_r = r;
    t0_lt_note(at, 3, r, 0, 0, 0);
    return 0;
}

// Where t0_loc_load's mov rax, r (a local in register r) ended, and r.
var t0_rl_end: u64;
var t0_rl_r: u64;

// asm_len after a store intrinsic's mov rax, rcx (its value).
var t0_sv_end: u64;
// rax = v (a number or const); a store right after takes v itself.
var t0_im_end: u64;
var t0_im_v: u64;
// Where a "+ C" the checks proved (add rax, imm32 without its jb trap,
// t0_gen_op_simple) ended: a load64 / load8 / store64 / store8 right after
// it takes C as its displacement instead (t0_ad_take).
var t0_ad_end: u64;
// After t0_ad_take: the register + 1 the address's base is in when the add
// came right after t0_loc_load's mov rax, r (dropped too), else 0 (rax).
var t0_ad_r: u64;
@total fn t0_imm(v: u64) -> u64 {
    asm_mov_imm(RAX, v);
    t0_ub_set(v);
    t0_im_end = 0;
    if v < 0x80000000 {
        t0_im_end = asm_len;
        t0_im_v = v;
    }
    return 0;
}

// The local at d = rax.
@total fn t0_loc_store(d: u64) -> u64 {
    let r = rc_use(d);
    if t0_im_end != 0 && t0_im_end == asm_len && asm_bound_at != asm_len + 1 && asm_len >= 5 && asm_code[asm_len - 5] == 0xb8 {
        // rax = imm32 just before (5 bytes): mov the local, imm32 instead,
        // and rax holds nothing known.
        t0_rewind(asm_len - 5);
        t0_im_end = 0;
        t0_ub_end = 0;
        t0_st_end = 0;
        if r == 0 {
            asm_b3(0x48, 0xc7, 0x85);
            asm_u32(d);
            asm_u32(t0_im_v);
        } else {
            asm_mov_imm(r - 1, t0_im_v);
        }
        return 0;
    }
    if r == 0 {
        asm_frame_store(d);
    } else {
        r = r - 1;
        if t0_lt_to(r) {
            return 0;
        }
        asm_rex(1, 0, r);
        asm_byte(0x89);
        asm_byte(0xc0 | (r & 7));
    }
    t0_st_end = asm_len;
    t0_st_d = d;
    return 0;
}

// mul the local at d (rdx:rax = rax * it); the high half traps: jc.
@total fn t0_loc_mul(d: u64) -> u64 {
    let r = rc_use(d);
    if r == 0 {
        asm_b3(0x48, 0xf7, 0xa5);
        asm_u32(d);
    } else {
        r = r - 1;
        asm_rex(1, 0, r);
        asm_byte(0xf7);
        asm_byte(0xe0 | (r & 7));
    }
    if t0_nc == 0 {
        asm_jcc(CC_B, t0_g_trap);
    }
    return 0;
}

// eax = the low 32 bits of the local at d (rax = local & 0xffffffff).
@total fn t0_loc_load32(d: u64) -> u64 {
    let r = rc_use(d);
    if r == 0 {
        asm_b2(0x8b, 0x85);
        asm_u32(d);
        return 0;
    }
    r = r - 1;
    asm_rex(0, r, 0);
    asm_byte(0x89);
    asm_byte(0xc0 | ((r & 7) << 3));
    return 0;
}

// op rax, the local at d (op one of the REX.W r64, r/m64 opcodes).
@total fn t0_loc_op(op: u64, d: u64) -> u64 {
    let r = rc_use(d);
    if r == 0 {
        asm_b3(0x48, op, 0x85);
        asm_u32(d);
        return 0;
    }
    r = r - 1;
    asm_rex(1, 0, r);
    asm_byte(op);
    asm_byte(0xc0 | (r & 7));
    return 0;
}

// rcx = the local at d.
@total fn t0_loc_rcx(d: u64) -> u64 {
    let r = rc_use(d);
    if r == 0 {
        asm_b3(0x48, 0x8b, 0x8d);
        asm_u32(d);
        return 0;
    }
    r = r - 1;
    asm_rex(1, 1, r);
    asm_byte(0x8b);
    asm_byte(0xc8 | (r & 7));
    return 0;
}

// A loop's fuel step on the counter at d: 0 traps (sub 1 borrows: jb), else -1.
@total fn t0_loc_fuel(d: u64) -> u64 {
    let r = rc_use(d);
    if r == 0 {
        // sub qword [rbp + d], 1
        asm_b3(0x48, 0x83, 0xad);
        asm_u32(d);
        asm_byte(1);
    } else {
        // sub r, 1
        r = r - 1;
        asm_rex(1, 0, r);
        asm_byte(0x83);
        asm_byte(0xe8 | (r & 7));
        asm_byte(1);
    }
    asm_jcc(CC_B, t0_g_trap);
    return 0;
}

// mov [rbp + d], r (save 1) or mov r, [rbp + d] (save 0).
@total fn rc_frame_reg(save: u64, r: u64, d: u64) -> u64 {
    asm_rex(1, r, 0);
    if save {
        asm_byte(0x89);
    } else {
        asm_byte(0x8b);
    }
    asm_byte(0x85 | ((r & 7) << 3));
    asm_u32(d);
    return 0;
}

// Around code that clobbers r8-r11 (syscalls, the runtime routines,
// syscall6's argument registers): push (1) or pop (0) all of r8-r11, since
// any caller up the stack may keep a local (or the carry) in them; with
// full, also rbx and r12-r15 (call2's foreign code need not keep them).
// Emitted before the arguments are evaluated and after the operation, so
// popped arguments never overwrite a live register.
// Register j of rbx, r12, r13, r14, r15, r8, r9, r10 (the depth), r11.
@total fn rc_vol_reg(j: u64) -> u64 {
    if j == 0 {
        return 3;
    }
    if j < 5 {
        return 11 + j;
    }
    return j + 3;
}
@total fn rc_save_vol(push: u64, full: u64) -> u64 {
    let first = 5;
    if full {
        first = 0;
    }
    let i = 0;
    let n = 9 - first;
    while i < n && i < 9 fuel 9 {
        let j = first + i;
        if push == 0 {
            j = 8 - i;
        }
        let r = rc_vol_reg(j);
        asm_rex(0, 0, r);
        if push {
            asm_byte(0x50 | (r & 7));
        } else {
            asm_byte(0x58 | (r & 7));
        }
        i = i + 1;
    }
    return 0;
}

// The fallback: the RC_NREG hottest counters get registers of their own.
@total fn rc_assign1() -> u64 {
    rc_nused = 0;
    // A leaf with no intrinsic that clobbers registers (t0_vol) keeps its
    // two hottest in rsi and rdi: no caller keeps a local there across a
    // call, so they are not saved (exit's mov rdi does not return).
    let nf = 2;
    if t0_leaf && t0_vol == 0 {
        nf = 0;
    }
    let it = 0;
    while rc_nused < RC_NREG && it < 10 fuel 10 {
        it = it + 1;
        let best = RC_N;
        let bc = TZ_RC_MIN;
        let i = 0;
        while i < rc_n && i < RC_N fuel RC_N {
            let k = rc_list[i];
            if rc_reg[k] == 0 && rc_cnt[k] > bc {
                bc = rc_cnt[k];
                best = k;
            }
            i = i + 1;
        }
        if best == RC_N {
            break;
        }
        if nf < 2 {
            rc_reg[best] = 7 + nf;
            nf = nf + 1;
            continue;
        }
        // rbx, r12-r15, then r8, r9, and r11 unless it holds the carry.
        if rc_nused == 7 && cy_used {
            break;
        }
        let r = 3;
        if rc_nused > 0 && rc_nused < 5 {
            r = 11 + rc_nused;
        } else if rc_nused >= 5 {
            r = rc_nused + 3 + (rc_nused == 7);
        }
        rc_reg[best] = r + 1;
        rc_used[rc_nused] = r;
        rc_nused = rc_nused + 1;
    }
    return 0;
}

// The function calls an intrinsic that clobbers r8-r11 (and rsi, rdi).
var t0_vol: u64;

// Pass 1: a loop opens (its head, before the condition) and closes (after
// its last jump back); rc_loop_open returns the access number to close with.
@total fn rc_loop_open() -> u64 {
    return rc_t;
}
@total fn rc_loop_close(t0: u64) -> u64 {
    if rc_mode != 1 {
        return 0;
    }
    let t1 = rc_t;
    if t1 <= t0 {
        return 0;
    }
    let n = rc_nlp;
    if n >= RC_LP {
        rc_bad = 1;
        return 0;
    }
    if t1 >= RC_SEQ {
        rc_bad = 1;
        return 0;
    }
    rc_lps[n] = 2 * t0;
    rc_lpe[n] = 2 * t1 - 1;
    rc_nlp = n + 1;
    return 0;
}

// Pass 1: a call point (above) from access number a to b.
@total fn rc_cp_note(kind: u64, a: u64, b: u64) -> u64 {
    if rc_mode != 1 {
        return 0;
    }
    let n = rc_ncp;
    if n >= RC_CP {
        rc_bad = 1;
        return 0;
    }
    let sh = n_loops * TZ_LOOP_W_LOG2;
    if sh > TZ_LOOP_W_CAP {
        sh = TZ_LOOP_W_CAP;
    }
    if a == 0 || b == 0 || b >= RC_SEQ || a > b {
        rc_bad = 1;
        return 0;
    }
    rc_cpt[n] = 2 * a - 1;
    rc_cpe[n] = 2 * b - 1;
    rc_cpk[n] = kind;
    rc_cpw[n] = 1 << sh;
    rc_ncp = n + 1;
    return 0;
}

// Whether function s never returns: its body has an exit(...) statement at
// its top level before any return (a statement that always runs, since
// nothing before it returns; a trap or a loop that never ends does not
// return either).
@total fn rc_noret(s: u64) -> u64 {
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    if rc_nr[s] != 0 {
        return rc_nr[s] == 2;
    }
    rc_nr[s] = 1;
    let f = 0;
    let i = 0;
    let found = 0;
    while i < n_fl && i < MAX_FN fuel MAX_FN {
        if fl_sym[i] == s {
            f = fl_tok[i];
            found = 1;
            break;
        }
        i = i + 1;
    }
    if found == 0 || f >= MAX_TOK {
        return 0;
    }
    // the body's "{"
    let t = f;
    while t < MAX_TOK && tok_kind[t] != TK_EOF && !(tok_kind[t] == TK_P && tok_val[t] == P_LB) fuel MAX_TOK {
        t = t + 1;
    }
    if t >= MAX_TOK - 1 {
        return 0;
    }
    if tok_kind[t] == TK_EOF {
        return 0;
    }
    let depth = 0;
    while t < T0_TOK1 && tok_kind[t] != TK_EOF fuel MAX_TOK {
        let k = tok_kind[t];
        let v = tok_val[t];
        if depth >= MAX_TOK {
            fail_at(1, 0);
        }
        if k == TK_P && v == P_LB {
            depth = depth + 1;
        } else if k == TK_P && v == P_RB {
            if depth <= 1 {
                return 0;
            }
            depth = depth - 1;
        } else if k == TK_IDENT && v == S_RETURN {
            return 0;
        } else if k == TK_IDENT && v == S_EXIT && depth == 1 && t > 0 {
            let pk = tok_kind[t - 1];
            let pv = tok_val[t - 1];
            if tok_kind[t + 1] == TK_P && tok_val[t + 1] == P_LP && pk == TK_P && (pv == P_SEMI || pv == P_LB || pv == P_RB) {
                rc_nr[s] = 2;
                return 1;
            }
        }
        t = t + 1;
    }
    return 0;
}

// Whether the tokens from t are f(...); for a function f that never returns.
@total fn t0_noret_call(t: u64) -> u64 {
    if t >= T0_TOK2 {
        return 0;
    }
    let f = tok_val[t];
    if tok_kind[t] != TK_IDENT || f >= SYM_CAP || f <= S_CONTINUE {
        return 0;
    }
    if fn_def[f] == 0 || tok_kind[t + 1] != TK_P || tok_val[t + 1] != P_LP {
        return 0;
    }
    let depth = 0;
    let i = t + 1;
    while i < T0_TOK1 && tok_kind[i] != TK_EOF fuel MAX_TOK {
        if depth >= MAX_TOK {
            fail_at(1, 0);
        }
        if tok_kind[i] == TK_P && tok_val[i] == P_LP {
            depth = depth + 1;
        } else if tok_kind[i] == TK_P && tok_val[i] == P_RP {
            if depth == 0 {
                return 0;
            }
            depth = depth - 1;
            if depth == 0 {
                if tok_kind[i + 1] != TK_P || tok_val[i + 1] != P_SEMI {
                    return 0;
                }
                return rc_noret(f);
            }
        }
        i = i + 1;
    }
    return 0;
}

// Pass 2, around a call that returns (save 1 before it, 0 after): push or
// pop rsi and rdi where a counter's range in them crosses access number t.
@total fn rc_wrap(save: u64, t: u64) -> u64 {
    if rc_mode != 0 || rc_lr == 0 {
        return 0;
    }
    let m = 0;
    let c = 0;
    while c < rc_ncand && c < RC_CAND fuel RC_CAND {
        let g = rc_cand[c];
        if g >= RC_RG {
            fail_at(1, 0);
        }
        let r = rc_rr[g];
        if t == 0 || t >= RC_SEQ {
            fail_at(1, 0);
        }
        let tc = 2 * t - 1;
        if rc_rs[g] < tc && tc <= rc_re[g] {
            if r == 7 {
                m = m | 1;
            } else if r == 8 {
                m = m | 2;
            }
        }
        c = c + 1;
    }
    if save {
        if (m & 1) != 0 {
            asm_byte(0x56);
        }
        if (m & 2) != 0 {
            asm_byte(0x57);
        }
    } else {
        if (m & 2) != 0 {
            asm_byte(0x5f);
        }
        if (m & 1) != 0 {
            asm_byte(0x5e);
        }
    }
    return 0;
}

// Whether rsi or rdi may hold a counter over a to b: 0 no, else 1 + the
// weighted calls it crosses.
@total fn rc_si_cost(a: u64, b: u64) -> u64 {
    let w = 1;
    let i = 0;
    while i < rc_ncp && i < RC_CP fuel RC_CP {
        let ct = rc_cpt[i];
        if rc_cpk[i] == 2 {
            if ct <= b && rc_cpe[i] >= a {
                return 0;
            }
        } else if a < ct && ct <= b {
            let cw = rc_cpw[i];
            if w >= SF_INF || cw >= SF_INF {
                return 0;
            }
            w = w + cw;
        }
        i = i + 1;
    }
    return w;
}

// Saved register j (0..) of the allocation order, or 16 past it: rbx,
// r12-r15, r8, r9, r11 (not while r11 holds the carry).
@total fn rc_order(j: u64) -> u64 {
    if j == 0 {
        return 3;
    }
    if j == 1 {
        return 12;
    }
    if j == 2 {
        return 13;
    }
    if j == 3 {
        return 14;
    }
    if j == 4 {
        return 15;
    }
    if j == 5 {
        return 8;
    }
    if j == 6 {
        return 9;
    }
    if j == 7 && cy_used == 0 {
        return 11;
    }
    return 16;
}

// After the counting pass: counters by weight, each into the first register
// of the order no counter already there overlaps (live ranges above).
@total fn rc_assign() -> u64 {
    rc_nused = 0;
    rc_ncand = 0;
    let nr = rc_nrg;
    if nr > RC_RG {
        fail_at(1, 0);
    }
    // to the end of every statement holding one of its accesses (the
    // statement that holds a place's index may hold an inlined body whose
    // own statements hold the index's last access)
    let tn = rc_t;
    if tn > RC_SEQ {
        tn = RC_SEQ;
    }
    let t = 1;
    while t < tn && t < RC_SEQ fuel RC_SEQ {
        let st = rc_ts[t];
        let g = rc_tr[t];
        if g >= RC_RG {
            fail_at(1, 0);
        }
        if st != 0 && st < RC_ST && rc_se[st] > rc_re[g] {
            rc_re[g] = rc_se[st];
        }
        t = t + 1;
    }
    // widen over the loops each range straddles, innermost first
    let l = 0;
    while l < rc_nlp && l < RC_LP fuel RC_LP {
        let ls = rc_lps[l];
        let le = rc_lpe[l];
        let g = 0;
        while g < nr && g < RC_RG fuel RC_RG {
            let a = rc_rs[g];
            let b = rc_re[g];
            if a <= le && b >= ls && (a < ls || b > le) {
                if a > ls {
                    rc_rs[g] = ls;
                }
                if b < le {
                    rc_re[g] = le;
                }
            }
            g = g + 1;
        }
        l = l + 1;
    }
    // the candidates, hottest first (rc_rr marks the ones taken, reset below)
    let it = 0;
    while it < RC_CAND fuel RC_CAND {
        it = it + 1;
        let best = RC_RG;
        let bc = TZ_RC_MIN;
        let g = 0;
        while g < nr && g < RC_RG fuel RC_RG {
            // a parameter passed on the stack costs a load in the prologue
            // to keep in a register, which its accesses (a memory operand
            // is one instruction either way) win back only when they are
            // many or in a loop
            let wmin = TZ_RC_MIN;
            if rc_rk[g] >= RC_SLOTS && rc_np > T0_RA_MAX {
                wmin = 2 * TZ_RC_MIN;
            }
            if rc_rr[g] == 0 && rc_rw[g] > bc && rc_rw[g] > wmin {
                bc = rc_rw[g];
                best = g;
            }
            g = g + 1;
        }
        if best == RC_RG {
            break;
        }
        let n = rc_ncand;
        if n >= RC_CAND {
            break;
        }
        rc_cand[n] = best;
        rc_ncand = n + 1;
        rc_rr[best] = 17;
    }
    let c = 0;
    while c < rc_ncand && c < RC_CAND fuel RC_CAND {
        let g = rc_cand[c];
        if g >= RC_RG {
            fail_at(1, 0);
        }
        rc_rr[g] = 0;
        c = c + 1;
    }
    // each candidate: the registers taken over its range, then the first free
    c = 0;
    while c < rc_ncand && c < RC_CAND fuel RC_CAND {
        let g = rc_cand[c];
        if g >= RC_RG {
            fail_at(1, 0);
        }
        let a = rc_rs[g];
        let b = rc_re[g];
        let busy = 0;
        let q = 0;
        while q < c && q < RC_CAND fuel RC_CAND {
            let g2 = rc_cand[q];
            if g2 >= RC_RG {
                fail_at(1, 0);
            }
            let r2 = rc_rr[g2];
            if r2 != 0 && r2 <= 16 && rc_rs[g2] <= b && a <= rc_re[g2] {
                busy = busy | (1 << (r2 - 1));
            }
            q = q + 1;
        }
        // rsi or rdi when they cost nothing, else a saved register, else
        // rsi or rdi when the calls they cross weigh under a quarter
        let sc = rc_si_cost(a, b);
        let r = 16;
        if sc == 1 && (busy & 64) == 0 {
            r = 6;
        } else if sc == 1 && (busy & 128) == 0 {
            r = 7;
        } else {
            let j = 0;
            while j < 16 fuel 16 {
                let r1 = rc_order(j);
                if r1 >= 16 {
                    break;
                }
                if (busy & (1 << r1)) == 0 {
                    r = r1;
                    break;
                }
                j = j + 1;
            }
            if r == 16 && sc > 1 && sc < SF_INF && 4 * sc < rc_rw[g] {
                if (busy & 64) == 0 {
                    r = 6;
                } else if (busy & 128) == 0 {
                    r = 7;
                }
            }
        }
        if r < 16 {
            rc_rr[g] = r + 1;
            let k = rc_rk[g];
            if k >= RC_N {
                fail_at(1, 0);
            }
            if k >= RC_SLOTS {
                // the prologue reads a parameter's register by its counter
                rc_reg[k] = r + 1;
            }
            if r != 6 && r != 7 {
                // saved: once per register
                let seen = 0;
                let u = 0;
                while u < rc_nused && u < RC_NREG fuel RC_NREG {
                    if rc_used[u] == r {
                        seen = 1;
                    }
                    u = u + 1;
                }
                if seen == 0 {
                    let nu = rc_nused;
                    if nu >= RC_NREG {
                        fail_at(1, 0);
                    }
                    rc_used[nu] = r;
                    rc_nused = nu + 1;
                }
            }
        }
        c = c + 1;
    }
    return 0;
}

@total fn rc_clear() -> u64 {
    let i = 0;
    while i < rc_n && i < RC_N fuel RC_N {
        let k = rc_list[i];
        if k >= RC_N {
            fail_at(1, 0);
        }
        rc_cnt[k] = 0;
        rc_reg[k] = 0;
        rc_cur[k] = 0;
        i = i + 1;
    }
    rc_n = 0;
    rc_nrg = 0;
    rc_nused = 0;
    rc_t = 1;
    rc_nlp = 0;
    rc_ncp = 0;
    rc_bad = 0;
    rc_lr = 0;
    return 0;
}

// rax = the address of global s (Gen::place on a name); its type.
@total fn gen_place_global(s: u64) -> u64 {
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    if gv_def[s] == 0 {
        // a ghost (tl0c/modes.tl) has no place in the code: 197
        if md_ghost_named(il_cur, s) {
            t0_fail(197);
        }
        t0_fail(30);
    }
    if gv_addr[s] < 0x7fff0000 {
        // lea rax, [disp32]: folds into a load or store (t0_lea).
        t0_lea(16, 16, 0, gv_addr[s]);
    } else {
        if s >= SYM_CAP {
            fail_at(1, 0);
        }
        asm_mov_imm(RAX, gv_addr[s]);
    }
    return gv_ty[s];
}

@total fn gen_load(t: u64) -> u64 {
    if t >= MAX_TY {
        fail_at(1, 0);
    }
    let k = ty_kind[t];
    if t0_ea_end != 0 && t0_ea_end == asm_len && (k == TYK_U64 || k == TYK_U8) {
        // Fold the element address's lea into the load.
        let at = t0_ea_at;
        t0_rewind(at);
        t0_ea_end = 0;
        if k == TYK_U64 {
            t0_ea_emit(1, 0x8b, 0, 0, t0_ea_b, t0_ea_i, t0_ea_s, t0_ea_d);
            t0_lt_note(at, 1, t0_ea_b, t0_ea_i, t0_ea_s, t0_ea_d);
        } else {
            t0_ea_emit(0, 0x0f, 0xb6, 0, t0_ea_b, t0_ea_i, t0_ea_s, t0_ea_d);
            t0_lt_note(at, 4, t0_ea_b, t0_ea_i, t0_ea_s, t0_ea_d);
            t0_ub_set(255);
        }
        return 0;
    }
    let at0 = asm_len;
    if k == TYK_U64 {
        asm_load_rax_mrax();
        t0_lt_note(at0, 1, 0, 16, 0, 0);
    } else if k == TYK_U8 {
        asm_movzx_eax_mrax();
        t0_lt_note(at0, 4, 0, 16, 0, 0);
        t0_ub_set(255);
    } else {
        t0_fail(35);
    }
    return 0;
}

// ---- global scalars ----
// A global u64 or u8 (not an array or struct) whose address fits a disp32 is
// read and written as [disp32] (mod 00, SIB 25) instead of movabs rax, its
// address, then [rax]: the same bytes moved, one instruction fewer.

// For a name that is not a local or const: 1 a global u64, 2 a global u8,
// at an address below 2^31; else 0.
@total fn t0_gscalar(s: u64) -> u64 {
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    if s <= S_CONTINUE || gv_def[s] == 0 || gv_addr[s] >= 0x7ffffff0 {
        return 0;
    }
    let gt = gv_ty[s];
    if gt >= MAX_TY {
        fail_at(1, 0);
    }
    let k = ty_kind[gt];
    if k == TYK_U64 {
        return 1;
    }
    if k == TYK_U8 {
        return 2;
    }
    return 0;
}

// rax (dst 0) or rcx (dst 1) = the global scalar of kind g at address a.
@total fn t0_gload(dst: u64, g: u64, a: u64) -> u64 {
    if g == 1 {
        asm_b3(0x48, 0x8b, 0x04 | (dst << 3));
    } else {
        asm_b3(0x0f, 0xb6, 0x04 | (dst << 3));
    }
    asm_byte(0x25);
    asm_u32(a);
    return 0;
}

// Finish a lazy result as a value in rax.
@total fn gen_value(k: u64) -> u64 {
    if k == T0_K_NAME {
        let s = r_sym;
        let d = gen_local(s);
        if d != 0 {
            t0_loc_load(d - 1);
            let u = t0_bm_get(d - 1);
            if u != T0_NOB {
                t0_ub_set(u);
            }
            return 0;
        }
        if s >= SYM_CAP {
            fail_at(1, 0);
        }
        if cn_def[s] {
            t0_imm(cn_val[s]);
            return 0;
        }
        let g = t0_gscalar(s);
        if g != 0 {
            t0_gload(0, g, gv_addr[s]);
            return 0;
        }
        gen_load(gen_place_global(s));
        return 0;
    }
    if k == K_PLACE {
        gen_load(r_ty);
    }
    return 0;
}

// Finish a lazy result as a place: rax = its address; its type.
@total fn gen_to_place(k: u64) -> u64 {
    if k == T0_K_NAME {
        return gen_place_global(r_sym);
    }
    if k != K_PLACE {
        t0_fail(34);
    }
    return r_ty;
}

// ---- array indexing ----
// a[i] checks i < N (N the array's static length) and forms the element's
// address, folded into the load when the place is read. The check is
// dropped only where i < N is proven at compile time:
//   - i is a number or const below N;
//   - i's value has a known upper bound below N (t0_ub: from literals,
//     consts, u8 loads, load8, & % / >> + - * | ^ of bounded operands,
//     and locals' bounds below);
//   - i is a local with a known bound (t0_bm: "let x = e" or "x = e" with e
//     bounded, a conjunct x < C / x <= C / x == C of an enclosing while or
//     if condition or of the left of &&, x < C after "if x >= C" whose
//     block always leaves by return, break or continue, and x * m + c < N
//     after a passed check of a[x * m + c]).
// A local's bound is a compile-time stack (bm_*) of (frame displacement,
// bound) pairs, newest first: an assignment without a bound pushes "none";
// a while first drops the bounds of every local named on the left of "="
// in its condition or body (their values change around the back edge),
// and its body's and an if branch's pushes are undone when they end, a
// local the branch marked keeping the larger of its two bounds. Code is
// compiled in source order, so a mark reaches only code its cause
// dominates. tl0 locals have no address and calls cannot reach the
// caller's frame, so nothing else changes them.
//
// The element address is a lea (t0_lea) that the load, the store or a
// field's offset folds into: a[i] is mov rax, [a + i * 8] with i in its
// register; a store of a lone value goes through rdx without push / pop.

const T0_NOB = 18446744073709551615;
const BM_N = 16384;
var t0_ub: u64;
var t0_ub_end: u64;
var bm_d: [u64; BM_N];
var bm_u: [u64; BM_N];
// trusted: marks are restored from saved copies of bm_n (t0_bm_join and
// the loop exits), which the prover does not follow.
@capacity(BM_N, trusted) var bm_n: u64;
var bm_off: u64;
// The last statement of the block just compiled always leaves it.
var t0_exit: u64;
// The last lea of an element address (asm_len after it, where it starts,
// and its base, index, scale and disp), for gen_load to fold.
var t0_ea_end: u64;
@capacity(ASM_CAP, drop) var t0_ea_at: u64;
var t0_ea_b: u64;
var t0_ea_i: u64;
var t0_ea_s: u64;
var t0_ea_d: u64;

// rax's value is at most v (until the next byte is emitted).
@total fn t0_ub_set(v: u64) -> u64 {
    t0_ub = v;
    t0_ub_end = asm_len;
    return 0;
}

// An upper bound of rax's value, or T0_NOB.
@total fn t0_ub_get() -> u64 {
    if t0_ub_end != 0 && t0_ub_end == asm_len {
        return t0_ub;
    }
    return T0_NOB;
}

@total fn t0_min(a: u64, b: u64) -> u64 {
    if a < b {
        return a;
    }
    return b;
}

// The bound of l op r for operand bounds lu and ru (ri: r is exactly ru).
@total fn t0_ub_op(op: u64, lu: u64, ru: u64, ri: u64) -> u64 {
    if op == P_AMP {
        return t0_min(lu, ru);
    }
    if op == P_PCT {
        if ru != T0_NOB && ru > 0 {
            return t0_min(lu, ru - 1);
        }
        return lu;
    }
    if op == P_SLASH && ri && ru > 0 {
        return lu / ru;
    }
    if op == P_SLASH || op == P_MINUS {
        return lu;
    }
    if op == P_SHR {
        if ri && ru < 64 {
            return lu >> ru;
        }
        return lu;
    }
    if lu == T0_NOB || ru == T0_NOB {
        return T0_NOB;
    }
    // The sum and product below fit: wadd and wmul do not wrap there.
    if op == P_PLUS {
        if lu <= T0_NOB - ru {
            return wadd(lu, ru);
        }
        return T0_NOB;
    }
    if op == P_STAR {
        if lu == 0 || ru <= T0_NOB / lu {
            return wmul(lu, ru);
        }
        return T0_NOB;
    }
    if op == P_PIPE || op == P_CARET {
        let m = lu | ru;
        m = m | (m >> 1);
        m = m | (m >> 2);
        m = m | (m >> 4);
        m = m | (m >> 8);
        m = m | (m >> 16);
        m = m | (m >> 32);
        return m;
    }
    return T0_NOB;
}

// After rax = l op r: record its bound when known.
@total fn t0_ub_fin(op: u64, lu: u64, ru: u64, ri: u64) -> u64 {
    let u = t0_ub_op(op, lu, ru, ri);
    if u != T0_NOB {
        t0_ub_set(u);
    }
    return 0;
}

// The bound of the local at d among the first top marks, or T0_NOB.
@total fn t0_bm_at(top: u64, d: u64) -> u64 {
    if bm_off {
        return T0_NOB;
    }
    let i = top;
    let k = 0;
    while k < BM_N && i > 0 && i <= BM_N fuel BM_N {
        k = k + 1;
        i = i - 1;
        if bm_d[i] == d {
            return bm_u[i];
        }
    }
    return T0_NOB;
}

@total fn t0_bm_get(d: u64) -> u64 {
    if bm_n == 0 {
        return T0_NOB;
    }
    return t0_bm_at(bm_n, d);
}

// The local at d now holds a value at most u (T0_NOB: unknown).
@total fn t0_bm_set(d: u64, u: u64) -> u64 {
    if u == T0_NOB && t0_bm_get(d) == T0_NOB {
        return 0;
    }
    if bm_n == BM_N {
        // Out of room: forget every bound for the rest of the function.
        bm_off = 1;
        return 0;
    }
    bm_d[bm_n] = d;
    bm_u[bm_n] = u;
    bm_n = bm_n + 1;
    return 0;
}

// After a branch that falls through to where its skipping path joins it:
// undo its marks (from s0; those from s1 on are its body's), a local the
// body marked keeping the larger of its bounds at s0 and at the body's end.
@total fn t0_bm_join(s0: u64, s1: u64) -> u64 {
    let e = bm_n;
    let m = e;
    let j = s1;
    while j < e && j < BM_N fuel BM_N {
        let d = bm_d[j];
        let u0 = t0_bm_at(s0, d);
        if u0 != T0_NOB {
            let ue = t0_bm_at(e, d);
            if ue > u0 {
                if m >= BM_N {
                    bm_off = 1;
                    return 0;
                }
                bm_d[m] = d;
                bm_u[m] = ue;
                m = m + 1;
            }
        }
        j = j + 1;
    }
    j = e;
    let n = s0;
    while j < m && j < BM_N && n < BM_N fuel BM_N {
        bm_d[n] = bm_d[j];
        bm_u[n] = bm_u[j];
        n = n + 1;
        j = j + 1;
    }
    bm_n = n;
    return 0;
}

// A while's condition and body, tokens [a, b): drop the bound of every
// local named before a "=".
@total fn t0_bm_loop(a: u64, b: u64) -> u64 {
    if bm_n == 0 {
        return 0;
    }
    let i = a;
    while i < b && i < T0_TOK1 fuel MAX_TOK {
        if tok_kind[i] == TK_IDENT && tok_kind[i + 1] == TK_P && tok_val[i + 1] == P_EQ {
            let d = gen_local(tok_val[i]);
            if d != 0 {
                t0_bm_set(d - 1, T0_NOB);
            }
        }
        i = i + 1;
    }
    return 0;
}

// The token after the block starting at token t ("{"). A "}" before any
// "{" is a malformed block (error 10), not a depth to go below zero.
@total fn t0_block_end(t: u64) -> u64 {
    let depth = 0;
    let i = t;
    while i < MAX_TOK && tok_kind[i] != TK_EOF fuel MAX_TOK {
        if depth >= MAX_TOK {
            fail_at(1, 0);
        }
        if tok_kind[i] == TK_P {
            if tok_val[i] == P_LB {
                depth = depth + 1;
            } else if tok_val[i] == P_RB {
                if depth == 0 {
                    t0_fail(10);
                }
                depth = depth - 1;
                if depth == 0 {
                    return i + 1;
                }
            }
        }
        i = i + 1;
    }
    if i >= MAX_TOK {
        fail_at(1, 0);
    }
    return i;
}

// The value of token t if it is a number or const, with t0_cv_ok set.
var t0_cv_ok: u64;
@total fn t0_cval(t: u64) -> u64 {
    t0_cv_ok = 0;
    if t >= MAX_TOK {
        fail_at(1, 0);
    }
    if tok_kind[t] == TK_NUM {
        t0_cv_ok = 1;
        return tok_val[t];
    }
    let s = tok_val[t];
    if tok_kind[t] == TK_IDENT && s > S_CONTINUE && gen_local(s) == 0 {
        if s >= SYM_CAP {
            fail_at(1, 0);
        }
        if cn_def[s] {
            t0_cv_ok = 1;
            return cn_val[s];
        }
    }
    return 0;
}

// Tokens [a, a + 3) as x op C or C op x with x a local: x's displacement
// + 1 (0 if not), with t0_cmp_c = C and t0_cmp_op = op as if x were left.
var t0_cmp_c: u64;
var t0_cmp_op: u64;
@total fn t0_cmp3(a: u64) -> u64 {
    if a >= MAX_TOK - 1 {
        fail_at(1, 0);
    }
    if tok_kind[a + 1] != TK_P {
        return 0;
    }
    let op = tok_val[a + 1];
    if t0_op_cc(op) == 99 {
        return 0;
    }
    let x = a;
    let c = a + 2;
    if a >= MAX_TOK {
        fail_at(1, 0);
    }
    if tok_kind[a] != TK_IDENT || tok_val[a] <= S_CONTINUE || gen_local(tok_val[a]) == 0 {
        x = a + 2;
        c = a;
        if op == P_LT {
            op = P_GT;
        } else if op == P_GT {
            op = P_LT;
        } else if op == P_LE {
            op = P_GE;
        } else if op == P_GE {
            op = P_LE;
        }
    }
    if x >= MAX_TOK {
        fail_at(1, 0);
    }
    if tok_kind[x] != TK_IDENT || tok_val[x] <= S_CONTINUE {
        return 0;
    }
    let d = gen_local(tok_val[x]);
    if d == 0 {
        return 0;
    }
    t0_cmp_c = t0_cval(c);
    if t0_cv_ok == 0 {
        return 0;
    }
    t0_cmp_op = op;
    return d;
}

// Mark the bounds a true x < C or x <= C gives (x the local d - 1).
fn t0_bm_lt(d: u64, op: u64, c: u64) -> u64 {
    let u = T0_NOB;
    if op == P_LT && c > 0 {
        u = c - 1;
    } else if op == P_LE || op == P_EQEQ {
        u = c;
    }
    if u != T0_NOB {
        t0_bm_set(d - 1, t0_min(u, t0_bm_get(d - 1)));
    }
    return 0;
}

// A true condition, tokens [a, b): mark the bounds of its top-level
// conjuncts of the form x < C or x <= C.
@total fn t0_cond_marks(a: u64, b: u64) -> u64 {
    let depth = 0;
    let i = a;
    if b >= MAX_TOK {
        fail_at(1, 0);
    }
    if a >= MAX_TOK {
        // a > b: both scans are empty.
        return 0;
    }
    while i < b fuel MAX_TOK {
        if depth >= MAX_TOK {
            fail_at(1, 0);
        }
        if tok_kind[i] == TK_P {
            let v = tok_val[i];
            if v == P_LP || v == P_LS {
                depth = depth + 1;
            } else if v == P_RP || v == P_RS {
                if depth == 0 {
                    fail_at(1, 0);
                }
                depth = depth - 1;
            } else if v == P_OROR && depth == 0 {
                return 0;
            }
        }
        i = i + 1;
    }
    let cs = a;
    i = a;
    depth = 0;
    while i <= b fuel MAX_TOK {
        let end = i == b;
        if depth >= MAX_TOK {
            fail_at(1, 0);
        }
        if end == 0 && tok_kind[i] == TK_P {
            let v = tok_val[i];
            if v == P_LP || v == P_LS {
                depth = depth + 1;
            } else if v == P_RP || v == P_RS {
                if depth == 0 {
                    fail_at(1, 0);
                }
                depth = depth - 1;
            } else if v == P_ANDAND && depth == 0 {
                end = 1;
            }
        }
        if end {
            // cs <= i + 1 <= b + 1 always; the first test lets the checker
            // see cs + 3 fit.
            if cs < MAX_TOK && i == cs + 3 {
                let d = t0_cmp3(cs);
                if d != 0 {
                    t0_bm_lt(d, t0_cmp_op, t0_cmp_c);
                }
            }
            cs = i + 1;
        }
        i = i + 1;
    }
    return 0;
}

// The first "{" at or after token t (none occurs inside an expression).
@total fn t0_find_lb(t: u64) -> u64 {
    let i = t;
    while i < MAX_TOK && !(tok_kind[i] == TK_P && tok_val[i] == P_LB) fuel MAX_TOK {
        if tok_kind[i] == TK_EOF {
            return i;
        }
        i = i + 1;
    }
    if i >= MAX_TOK {
        fail_at(1, 0);
    }
    return i;
}

// op reg, [base + idx * 2^sc + disp]: opcode o1 (o2 != 0: o1 o2), REX.W
// w; base and idx 16 for none (idx never rsp; base never rsp). A disp
// below 0x80 is a disp8 when there is a base; r12 as base takes a SIB and
// rbp or r13 a displacement (mod 00 there means no base).
@total fn t0_ea_emit(w: u64, o1: u64, o2: u64, reg: u64, b: u64, ix: u64, sc: u64, disp: u64) -> u64 {
    let rex = 0x40 | (w << 3) | ((reg >> 3) << 2);
    if ix != 16 {
        rex = rex | ((ix >> 3) << 1);
    }
    if b != 16 {
        rex = rex | (b >> 3);
    }
    if rex != 0x40 {
        asm_byte(rex);
    }
    asm_byte(o1);
    if o2 != 0 {
        asm_byte(o2);
    }
    let r3 = (reg & 7) << 3;
    // mod: 00 no displacement, 0x40 disp8, 0x80 disp32 (with a base).
    let md = 0;
    if b != 16 && (disp != 0 || (b & 7) == 5) {
        md = 0x80;
        if disp < 0x80 {
            md = 0x40;
        }
    }
    if ix == 16 && b != 16 && (b & 7) != 4 {
        asm_byte(md | r3 | (b & 7));
    } else {
        let xi = 4;
        if ix != 16 {
            xi = ix & 7;
        }
        let bb = 5;
        if b != 16 {
            bb = b & 7;
        }
        asm_byte(md | r3 | 4);
        asm_byte((sc << 6) | (xi << 3) | bb);
    }
    if md == 0x40 {
        asm_byte(disp);
    } else if b == 16 || md != 0 {
        asm_u32(disp);
    }
    return 0;
}

// rax = base + idx * 2^sc + disp (base rax, rcx or 16 none), foldable.
@total fn t0_lea(b: u64, ix: u64, sc: u64, disp: u64) -> u64 {
    if b == 0 && ix == 16 && disp == 0 {
        return 0;
    }
    t0_ea_at = asm_len;
    t0_ea_emit(1, 0x8d, 0, 0, b, ix, sc, disp);
    t0_ea_end = asm_len;
    t0_ea_b = b;
    t0_ea_i = ix;
    t0_ea_s = sc;
    t0_ea_d = disp;
    return 0;
}

// ---- raw loads and stores through [base + index * 2^s + disp] ----
// load64, load8, store64, store8 and prefetch whose address is a sum of
// terms, each a number or const, a local, a local times 2^k (either side)
// or (local << k), with at most two locals and at most one of them scaled,
// address [base + index * 2^s + disp] directly, the locals read in their
// registers (or from the frame into a scratch register), instead of forming
// the address in rax. A scale past 8 shifts the index in a scratch
// register first. Loads and prefetch also take one term 2^k * (e) or
// (e) * 2^k (an expression e, with at most one unscaled local beside it):
// e is computed first, into rax, and is the index; its product gets the
// check it would have had (t0_shl_mul's). A sum with such a term, or a
// scaled local, as a whole expression is one lea (t0_lx_at). Taken only when no part of the sum can trap:
// every + proven not to carry (t0_pv), every * by 2^k proven (t0_pv) or
// bounded (the local's bound below 2^(64 - k)), and a shift by a constant
// never traps. The sum is then exact, so its order does not matter and the
// hardware's address arithmetic gives the same address; reading locals has
// no effects, so a store may compute its value first.

var t0_am_k: u64;
var t0_am_v: u64;
var t0_am_sh: u64;
// The matched address: base and index locals (displacement + 1, 0 none),
// the index's shift, the displacement and the token ending the address.
var t0_am_b: u64;
var t0_am_i: u64;
var t0_am_s: u64;
var t0_am_c: u64;
var t0_am_e: u64;
// The expression term: its first token + 1 (0 none) and its "*"; whether
// one is allowed (t0_am_xok) and whether the sum ends an expression rather
// than at a token (t0_am_at's end 0).
var t0_am_x: u64;
var t0_am_xt: u64;
var t0_am_xok: u64;
// The emitted address (t0_am_ea): base, index (16 none) and scale.
var t0_am_rb: u64;
var t0_am_ri: u64;
var t0_am_rs: u64;
// The largest displacement: a disp32 is sign-extended.
const T0_AM_LIM = 0x7fff0000;

// The term at t: t0_am_k 1 a number or const t0_am_v, 2 a local at
// displacement t0_am_v shifted left by t0_am_sh; the token after it, or 0.
@total fn t0_am_term(t: u64) -> u64 {
    if t >= MAX_TOK - 8 {
        return 0;
    }
    let p = 0;
    if tok_kind[t] == TK_P && tok_val[t] == P_LP {
        p = 1;
        t = t + 1;
    }
    if t0_simple_tok(t) == 0 {
        return 0;
    }
    let k = sa_k;
    let v = sa_v;
    let sh = 0;
    let o = t + 1;
    if tok_kind[o] == TK_P && (tok_val[o] == P_STAR || tok_val[o] == P_SHL) {
        let op = tok_val[o];
        if t0_simple_tok(o + 1) == 0 {
            return 0;
        }
        if op == P_SHL {
            // (x << k): no trap, the bits above go as an address's do.
            if p == 0 || k != 2 || sa_k != 1 || sa_v > 63 {
                return 0;
            }
            sh = sa_v;
        } else {
            if k == sa_k {
                return 0;
            }
            let c = sa_v;
            if k == 1 {
                c = v;
                v = sa_v;
            }
            sh = t0_log2(c);
            if sh > 63 {
                return 0;
            }
            // As t0_shl_mul: no check when proven or bounded.
            if sh != 0 && t0_pv(o) == 0 && (t0_bm_get(v) >> (64 - sh)) != 0 {
                return 0;
            }
        }
        k = 2;
        o = o + 2;
    }
    if p {
        if tok_kind[o] != TK_P || tok_val[o] != P_RP {
            return 0;
        }
        o = o + 1;
    }
    t0_am_k = k;
    t0_am_v = v;
    t0_am_sh = sh;
    return o;
}

// The expression term at t, 2^k * (e) or (e) * 2^k: t0_am_k 3, t0_am_v
// e's first token, t0_am_sh k, t0_am_xt the "*"; the token after it, or 0.
@total fn t0_am_xterm(t: u64) -> u64 {
    if t >= MAX_TOK - 8 {
        return 0;
    }
    let a = 0;
    let q = 0;
    let st = 0;
    let c = 0;
    if tok_kind[t] == TK_P && tok_val[t] == P_LP {
        a = t + 1;
        q = t0_arg_end(a);
        if q >= MAX_TOK - 3 || q == a || tok_kind[q] != TK_P || tok_val[q] != P_RP {
            return 0;
        }
        st = q + 1;
        if tok_kind[st] != TK_P || tok_val[st] != P_STAR || t0_simple_tok(st + 1) == 0 || sa_k != 1 {
            return 0;
        }
        c = sa_v;
        q = st + 2;
    } else {
        if t0_simple_tok(t) == 0 || sa_k != 1 {
            return 0;
        }
        c = sa_v;
        st = t + 1;
        if tok_kind[st] != TK_P || tok_val[st] != P_STAR || tok_kind[t + 2] != TK_P || tok_val[t + 2] != P_LP {
            return 0;
        }
        a = t + 3;
        q = t0_arg_end(a);
        if q >= MAX_TOK - 1 || q == a || tok_kind[q] != TK_P || tok_val[q] != P_RP {
            return 0;
        }
        q = q + 1;
    }
    let sh = t0_log2(c);
    if sh > 63 {
        return 0;
    }
    t0_am_k = 3;
    t0_am_v = a;
    t0_am_sh = sh;
    t0_am_xt = st;
    return q;
}

// Whether the token at o ends a sum that is a whole operand at the level
// of +: a token no operator of + or above continues (- and the lower
// operators then take the sum as their left operand).
@total fn t0_am_xend(o: u64) -> u64 {
    if o >= MAX_TOK {
        return 0;
    }
    let l = t0_level_at(o);
    if l != 0 {
        return l < 8 || (tok_kind[o] == TK_P && tok_val[o] == P_MINUS);
    }
    if tok_kind[o] != TK_P {
        return 0;
    }
    let v = tok_val[o];
    return v == P_RP || v == P_COMMA || v == P_SEMI || v == P_RS || v == P_LB;
}

// Whether the address at t, ended by the punctuation end at depth 0 (0:
// by t0_am_xend), is of the form above (t0_am_b, t0_am_i, t0_am_s,
// t0_am_x, t0_am_xt, t0_am_c, t0_am_e).
@total fn t0_am_at(t: u64, end: u64) -> u64 {
    let n = 0;
    let d1 = 0;
    let s1 = 0;
    let d2 = 0;
    let s2 = 0;
    let c = 0;
    let x = 0;
    let xs = 0;
    let xt = 0;
    let i = 0;
    while i < 8 fuel 8 {
        let o = t0_am_term(t);
        if o == 0 && t0_am_xok != 0 && x == 0 {
            o = t0_am_xterm(t);
        }
        if o == 0 || o >= MAX_TOK {
            return 0;
        }
        if t0_am_k == 3 {
            if t0_am_v >= MAX_TOK {
                return 0;
            }
            x = t0_am_v + 1;
            xs = t0_am_sh;
            xt = t0_am_xt;
        } else if t0_am_k == 1 {
            let v = t0_am_v;
            if v >= T0_AM_LIM || c >= T0_AM_LIM - v {
                return 0;
            }
            c = c + v;
        } else if n == 0 {
            d1 = t0_am_v;
            s1 = t0_am_sh;
            n = 1;
        } else if n == 1 {
            d2 = t0_am_v;
            s2 = t0_am_sh;
            n = 2;
        } else {
            return 0;
        }
        let fin = 0;
        if end == 0 {
            if tok_kind[o] == TK_P && tok_val[o] == P_PLUS {
                fin = 0;
            } else if t0_am_xend(o) {
                fin = 1;
            } else {
                return 0;
            }
        } else {
            if tok_kind[o] != TK_P {
                return 0;
            }
            fin = tok_val[o] == end;
        }
        if fin {
            // A frame displacement is a u32.
            if d1 > 0xffffffff || d2 > 0xffffffff {
                return 0;
            }
            t0_am_b = 0;
            t0_am_i = 0;
            t0_am_s = 0;
            t0_am_x = x;
            t0_am_xt = xt;
            t0_am_c = c;
            t0_am_e = o;
            if x != 0 {
                // e is the index: beside it at most one local, unscaled
                if n == 2 || (n == 1 && s1 != 0) {
                    return 0;
                }
                if n == 1 {
                    t0_am_b = d1 + 1;
                }
                t0_am_s = xs;
                return 1;
            }
            if n == 0 || (n == 2 && s1 != 0 && s2 != 0) {
                return 0;
            }
            if n == 2 && s1 != 0 {
                t0_am_b = d2 + 1;
                t0_am_i = d1 + 1;
                t0_am_s = s1;
            } else if n == 2 {
                t0_am_b = d1 + 1;
                t0_am_i = d2 + 1;
                t0_am_s = s2;
            } else if s1 == 0 {
                t0_am_b = d1 + 1;
            } else {
                t0_am_i = d1 + 1;
                t0_am_s = s1;
            }
            return 1;
        }
        if tok_val[o] != P_PLUS || t0_pv(o) == 0 {
            return 0;
        }
        t = o + 1;
        i = i + 1;
    }
    return 0;
}

// The register holding the address's local d + 1 (0 none: 16): its own,
// rax when a store of rax to it just ended (t0_loc_load's case), or
// scratch r (rax, rcx or rdx) loaded from the frame.
@total fn t0_am_reg(d: u64, r: u64) -> u64 {
    if d == 0 {
        return 16;
    }
    let g = rc_use(d - 1);
    if g != 0 {
        return g - 1;
    }
    if t0_st_end != 0 && t0_st_end == asm_len && t0_st_d == d - 1 && asm_bound_at != asm_len + 1 {
        return 0;
    }
    // mov r, [rbp + d]
    asm_b3(0x48, 0x8b, 0x85 | (r << 3));
    asm_u32(d - 1);
    return r;
}

// The matched address's registers (t0_am_rb, t0_am_ri, t0_am_rs; its
// displacement stays t0_am_c), scratch rb for the base and ri for the index
// (an expression index is rax, its base then in rcx). Returns the
// expression index's bound before scaling (T0_NOB without one).
@rec(T0_DEPTH256) fn t0_am_ea(dep: u64, rb: u64, ri: u64) -> u64 {
    if dep == 0 {
        t0_fail(48);
    }
    // e may hold raw addresses of its own, which match again.
    let ab = t0_am_b;
    let ai = t0_am_i;
    let as = t0_am_s;
    let ax = t0_am_x;
    let xt = t0_am_xt;
    let ac = t0_am_c;
    let ae = t0_am_e;
    let u = T0_NOB;
    let b = 16;
    let ix = 16;
    if ax != 0 {
        tp = ax - 1;
        gen_value(gen_expr(dep - 1, 1));
        u = t0_ub_get();
        want_p(P_RP);
        t0_nc = t0_pv(xt);
        if as > 3 {
            t0_shl_mul(as, u);
            as = 0;
        } else {
            t0_mul_chk(as, u);
        }
        t0_nc = 0;
        ix = 0;
        b = t0_am_reg(ab, 1);
    } else {
        b = t0_am_reg(ab, rb);
        ix = t0_am_reg(ai, ri);
        if as > 3 && ix < 16 {
            // mov ri, ix; shl ri, s (the local's own register unchanged)
            if ix != ri {
                t0_mov_rr(ri, ix);
                ix = ri;
            }
            asm_rex(1, 0, ri);
            asm_b2(0xc1, 0xe0 | (ri & 7));
            asm_byte(as);
            as = 0;
        }
    }
    if b == 16 && as == 0 {
        b = ix;
        ix = 16;
    }
    t0_am_rb = b;
    t0_am_ri = ix;
    t0_am_rs = as;
    t0_am_c = ac;
    t0_am_e = ae;
    return u;
}

// load64 or load8 (n) of the matched address into rax.
@rec(T0_DEPTH256) fn t0_am_load(dep: u64, n: u64) -> u64 {
    if dep == 0 {
        t0_fail(48);
    }
    t0_am_ea(dep - 1, 0, 1);
    if n == S_LOAD64 {
        t0_ea_emit(1, 0x8b, 0, 0, t0_am_rb, t0_am_ri, t0_am_rs, t0_am_c);
    } else {
        // movzx eax, byte [...]
        t0_ea_emit(0, 0x0f, 0xb6, 0, t0_am_rb, t0_am_ri, t0_am_rs, t0_am_c);
        t0_ub_set(255);
    }
    return 0;
}

// Whether the tokens at tp are a sum the matcher takes as a whole operand
// at the level of + that one lea computes in fewer instructions than the
// operators would: one with an expression term and another term, a local
// scaled by 2, 4 or 8 and another term, two locals and a constant, or a
// local and a constant ending a statement.
@total fn t0_lx_at() -> u64 {
    t0_am_xok = 1;
    let m = t0_am_at(tp, 0);
    t0_am_xok = 0;
    if m == 0 {
        return 0;
    }
    if t0_am_x != 0 {
        return t0_am_b != 0 || t0_am_c != 0;
    }
    if t0_am_s > 3 {
        return 0;
    }
    if t0_am_s != 0 {
        return t0_am_b != 0 || t0_am_c != 0;
    }
    if t0_am_b != 0 && t0_am_i == 0 && t0_am_c != 0 {
        // local + C ending its statement (no load or store to take C as
        // its displacement, t0_ad_take): lea, or lea r into a register
        // local (t0_lt_to)
        let e = t0_am_e;
        return e < MAX_TOK && tok_kind[e] == TK_P && tok_val[e] == P_SEMI;
    }
    return t0_am_b != 0 && t0_am_i != 0 && t0_am_c != 0;
}

// rax = the sum t0_lx_at matched: lea rax, [base + index * 2^s + disp],
// with its bound; tp past it.
@rec(T0_DEPTH256) fn t0_lx_emit(dep: u64) -> u64 {
    if dep == 0 {
        t0_fail(48);
    }
    let u = t0_am_c;
    if t0_am_b != 0 {
        u = t0_ub_op(P_PLUS, u, t0_bm_get(t0_am_b - 1), 0);
    }
    let s0 = t0_am_s;
    if s0 > 63 {
        fail_at(1, 0);
    }
    let ui = T0_NOB;
    if t0_am_i != 0 {
        ui = t0_bm_get(t0_am_i - 1);
    }
    let x = t0_am_x;
    let u2 = t0_am_ea(dep - 1, 0, 1);
    if x != 0 {
        ui = u2;
    }
    if s0 != 0 && ui != T0_NOB && (ui >> (64 - s0)) != 0 {
        ui = T0_NOB;
    }
    if ui != T0_NOB {
        ui = ui << s0;
    }
    u = t0_ub_op(P_PLUS, u, ui, 0);
    let at = asm_len;
    t0_ea_emit(1, 0x8d, 0, 0, t0_am_rb, t0_am_ri, t0_am_rs, t0_am_c);
    t0_lt_note(at, 5, t0_am_rb, t0_am_ri, t0_am_rs, t0_am_c);
    if u != T0_NOB {
        t0_ub_set(u);
    }
    let e = t0_am_e;
    if e >= MAX_TOK {
        fail_at(1, 0);
    }
    tp = e;
    return 0;
}

// store64 or store8 (n) of the value at a1 (through ")") to the matched
// address. A lone number, const or local value goes in rcx (the value left
// in rax by mov rax, rcx, which a statement drops); any other is computed
// first, into rax, and the address's locals are read after it.
@rec(T0_DEPTH256) fn t0_am_store(dep: u64, n: u64, a1: u64) -> u64 {
    if dep == 0 {
        t0_fail(48);
    }
    // The value may hold raw loads of its own, which match again.
    let ab = t0_am_b;
    let ai = t0_am_i;
    let as = t0_am_s;
    let ac = t0_am_c;
    let u = T0_NOB;
    let vr = 0;
    let rb = 1;
    if t0_simple_at(a1, P_RP) {
        if sa_k == 1 {
            u = sa_v;
        } else {
            u = t0_bm_get(sa_v);
        }
        // A local in a register is stored from it (for store8 only one
        // with a byte form without REX: bl, or r8b-r15b).
        let g = 0;
        if sa_k == 2 {
            g = rc_use(sa_v);
        }
        if g != 0 && (n == S_STORE64 || g == 4 || g > 8) {
            vr = g - 1;
            // pass 1 (no registers yet) read it twice, here and in
            // t0_load_simple: the same accesses for the live ranges
            rc_use(sa_v);
        } else {
            t0_load_simple(a1, P_RP, 1);
            vr = 1;
        }
        if a1 >= MAX_TOK - 2 {
            fail_at(1, 0);
        }
        tp = a1 + 2;
        rb = 0;
    } else {
        tp = a1;
        gen_value(gen_expr(dep - 1, 1));
        u = t0_ub_get();
        want_p(P_RP);
    }
    if n == S_STORE8 && u > 255 {
        // cmp the value, 255; ja trap
        asm_rex(1, 0, vr);
        asm_b2(0x81, 0xf8 | (vr & 7));
        asm_u32(255);
        asm_jcc(ASM_CC_A, t0_g_trap);
    }
    t0_am_b = ab;
    t0_am_i = ai;
    t0_am_s = as;
    t0_am_x = 0;
    t0_am_c = ac;
    t0_am_ea(dep - 1, rb, 2);
    if n == S_STORE64 {
        t0_ea_emit(1, 0x89, 0, vr, t0_am_rb, t0_am_ri, t0_am_rs, t0_am_c);
    } else {
        t0_ea_emit(0, 0x88, 0, vr, t0_am_rb, t0_am_ri, t0_am_rs, t0_am_c);
    }
    if vr != 0 {
        // mov rax, the value's register (a statement drops it)
        asm_rex(1, vr, 0);
        asm_b2(0x89, 0xc0 | ((vr & 7) << 3));
        t0_sv_end = asm_len;
    }
    return 0;
}

// The index at token t, through its "]", as x * m + c (x a local, m and c
// numbers or consts, "* m" optional, "+ c" repeated): x's displacement + 1
// (0 when not of this form), t0_af_m = m, t0_af_c = c.
var t0_af_m: u64;
var t0_af_c: u64;
@total fn t0_affine(t: u64) -> u64 {
    if t >= MAX_TOK {
        fail_at(1, 0);
    }
    if tok_kind[t] != TK_IDENT || tok_val[t] <= S_CONTINUE {
        return 0;
    }
    let d = gen_local(tok_val[t]);
    if d == 0 {
        return 0;
    }
    let m = 1;
    let c = 0;
    if t >= MAX_TOK - 2 {
        fail_at(1, 0);
    }
    let i = t + 1;
    if tok_kind[i] == TK_P && tok_val[i] == P_STAR {
        m = t0_cval(i + 1);
        if t0_cv_ok == 0 || m == 0 {
            return 0;
        }
        i = i + 2;
    }
    while i < T0_TOK2 && tok_kind[i] == TK_P && tok_val[i] == P_PLUS fuel MAX_TOK {
        let v = t0_cval(i + 1);
        if t0_cv_ok == 0 || v > T0_NOB - c {
            return 0;
        }
        // c + v fits: wadd does not wrap.
        c = wadd(c, v);
        i = i + 2;
    }
    if i >= MAX_TOK {
        fail_at(1, 0);
    }
    if tok_kind[i] != TK_P || tok_val[i] != P_RS {
        return 0;
    }
    t0_af_m = m;
    t0_af_c = c;
    return d;
}

// The bound of x * m + c from x's (the local d - 1) bound, or T0_NOB.
fn t0_ub_bound(d: u64, m: u64, c: u64) -> u64 {
    return t0_ub_op(P_PLUS, t0_ub_op(P_STAR, t0_bm_get(d - 1), m, 1), c, 1);
}

// After a passed check that x * m + c < n (x the local d - 1): x's bound.
@total fn t0_bm_learn(d: u64, m: u64, c: u64, n: u64) -> u64 {
    if d == 0 || n == 0 {
        return 0;
    }
    let n1 = n - 1;
    if c > n1 {
        return 0;
    }
    if m == 0 {
        fail_at(1, 0);
    }
    let u = (n1 - c) / m;
    let old = t0_bm_get(d - 1);
    if u < old {
        t0_bm_set(d - 1, u);
    }
    return 0;
}

// A store of the value at tp (through ";") to the place whose address is
// in rax or is the pending lea, of kind tk (u64 or u8), without push/pop
// when the value is a lone number, const or local (loaded into rdx), or
// when the lea uses no rax or rcx (the value is computed first: the lea's
// address is fixed and its index register is a local's, which the value
// cannot change). 0 when neither applies (nothing emitted).
@rec(T0_DEPTH256) fn t0_store(dep: u64, tk: u64) -> u64 {
    if dep == 0 {
        t0_fail(48);
    }
    let fold = t0_ea_end != 0 && t0_ea_end == asm_len;
    let b = 0;
    let ix = 16;
    let sc = 0;
    let disp = 0;
    if fold {
        b = t0_ea_b;
        ix = t0_ea_i;
        sc = t0_ea_s;
        disp = t0_ea_d;
    }
    let u = T0_NOB;
    let vr = 2;
    if t0_simple_at(tp, P_SEMI) {
        if sa_k == 1 {
            u = sa_v;
        } else {
            u = t0_bm_get(sa_v);
        }
        if fold {
            t0_rewind(t0_ea_at);
            t0_ea_end = 0;
        }
        t0_load_simple(tp, P_SEMI, 2);
        let t2 = tp;
        if t2 >= MAX_TOK - 1 {
            fail_at(1, 0);
        }
        tp = t2 + 2;
    } else if fold && b == 16 && ix != 0 && ix != 1 {
        t0_rewind(t0_ea_at);
        t0_ea_end = 0;
        gen_value(gen_expr(dep - 1, 1));
        u = t0_ub_get();
        want_p(P_SEMI);
        vr = 0;
    } else {
        return 0;
    }
    if tk == TYK_U64 {
        t0_ea_emit(1, 0x89, 0, vr, b, ix, sc, disp);
        return 1;
    }
    if u > 255 {
        if vr == 0 {
            asm_cmp_rax_255();
        } else {
            // cmp rdx, 255
            asm_b3(0x48, 0x81, 0xfa);
            asm_u32(255);
        }
        asm_jcc(ASM_CC_A, t0_g_trap);
    }
    t0_ea_emit(0, 0x88, 0, vr, b, ix, sc, disp);
    return 1;
}

// Hoisting: a check of a[x * m + c] that is needed checks instead the
// smallest bound on x that every a'[x * m' + c'] (a' a global array) in
// the straight-line code after it needs, and marks it: those checks are
// then elided. Moving a check earlier is unobservable in that code: it
// has no branch, loop, return, break, continue, && or ||, no call but to
// the pure intrinsics, no raw load or store and no assignment to x, so
// it either runs to its end or traps (every trap is the same ud2), and it
// makes no syscall in between; and every access it scans runs once the
// check does. The scan reads tokens from t; 1 when it emitted the check.
@total fn t0_ty_kind(t: u64) -> u64 {
    if t >= MAX_TY {
        fail_at(1, 0);
    }
    return ty_kind[t];
}

@total fn t0_pure_call(s: u64) -> u64 {
    return s == S_WADD || s == S_WSUB || s == S_WMUL || s == S_SAR || s == S_SLT || s == S_NEG || s == S_MULHI || s == S_ADC || s == S_SBB || s == S_CARRY || s == S_ROTL || s == S_ROTR || s == S_NOT || s == S_BSWAP;
}
@total fn t0_hoist(t: u64, xs: u64, d: u64, m: u64, c: u64, n: u64) -> u64 {
    if d == 0 || n == 0 {
        return 0;
    }
    let n1 = n - 1;
    if c > n1 {
        return 0;
    }
    if m == 0 {
        fail_at(1, 0);
    }
    let own = (n1 - c) / m;
    let u = own;
    t0_open_at = 0;
    // The statement's own return, assignment to x or let x ends the scan
    // at its ";".
    let semi = 0;
    let j = t0_stmt_tp;
    if j >= MAX_TOK || t >= MAX_TOK {
        fail_at(1, 0);
    }
    if tok_kind[j] == TK_IDENT && tok_val[j] == S_RETURN {
        semi = 1;
    }
    while j < t fuel MAX_TOK {
        if tok_kind[j] == TK_IDENT && tok_val[j] == xs && tok_kind[j + 1] == TK_P && tok_val[j + 1] == P_EQ {
            semi = 1;
        }
        if tok_kind[j] == TK_IDENT && tok_val[j] == S_LET && tok_kind[j + 1] == TK_IDENT && tok_val[j + 1] == xs {
            semi = 1;
        }
        j = j + 1;
    }
    let depth = 0;
    let i = t;
    let ni = 0;
    while ni < 20000 && i < T0_TOK1 fuel 20000 {
        ni = ni + 1;
        let k = tok_kind[i];
        let v = tok_val[i];
        if k == TK_EOF {
            break;
        }
        if k == TK_P {
            if v == P_LB || v == P_RB || v == P_ANDAND || v == P_OROR {
                break;
            }
            if v == P_SEMI && semi {
                break;
            }
            if v == P_LP {
                if depth >= MAX_TOK {
                    fail_at(1, 0);
                }
                depth = depth + 1;
            } else if v == P_RP {
                if depth == 0 {
                    // Closing a "(" opened before t: a call around the
                    // check runs after it, so only a group or a pure
                    // intrinsic is passed.
                    if t0_open_pure(t) == 0 {
                        break;
                    }
                } else {
                    depth = depth - 1;
                }
            }
        } else if k == TK_IDENT {
            if v >= SYM_CAP {
                fail_at(1, 0);
            }
            if v == S_IF || v == S_WHILE || v == S_RETURN || v == S_BREAK || v == S_CONTINUE || v == S_FUEL || v == S_ELSE {
                break;
            }
            let nk = tok_kind[i + 1];
            let nv = tok_val[i + 1];
            if v == S_LET && nk == TK_IDENT && nv == xs {
                break;
            }
            if v == xs && nk == TK_P && nv == P_EQ {
                break;
            }
            if nk == TK_P && nv == P_LP && t0_pure_call(v) == 0 {
                break;
            }
            if nk == TK_P && nv == P_LS && v > S_CONTINUE && gen_local(v) == 0 && gv_def[v] && t0_ty_kind(gv_ty[v]) == TYK_ARR {
                if t0_affine(i + 2) == d {
                    let gt = gv_ty[v];
                    if gt >= MAX_TY {
                        fail_at(1, 0);
                    }
                    let n2 = ty_b[gt];
                    if n2 == 0 {
                        break;
                    }
                    let n21 = n2 - 1;
                    let ac = t0_af_c;
                    if ac > n21 {
                        break;
                    }
                    let am = t0_af_m;
                    if am == 0 {
                        fail_at(1, 0);
                    }
                    let u2 = (n21 - ac) / am;
                    if u2 < u {
                        u = u2;
                    }
                }
            }
        }
        i = i + 1;
    }
    if u == own || u >= 0x7fffffff {
        return 0;
    }
    let r = rc_use(d - 1);
    let ir = 1;
    if r == 0 {
        // mov rcx, [rbp + disp32]
        asm_b3(0x48, 0x8b, 0x8d);
        asm_u32(d - 1);
    } else {
        ir = r - 1;
    }
    t0_bounds_reg(ir, u + 1);
    t0_bm_set(d - 1, u);
    return 1;
}

// The token where the statement being compiled starts.
var t0_stmt_tp: u64;

// The innermost "(" open before token t: whether it groups or opens a
// pure intrinsic's arguments (passing its ")" keeps the code straight).
var t0_open_at: u64;
@total fn t0_open_pure(t: u64) -> u64 {
    let depth = 0;
    let j = t;
    if t0_open_at != 0 && t0_open_at < t {
        j = t0_open_at;
    }
    let k = 0;
    while k < MAX_TOK && j > t0_stmt_tp && j <= MAX_TOK fuel MAX_TOK {
        k = k + 1;
        j = j - 1;
        if depth >= MAX_TOK {
            fail_at(1, 0);
        }
        if tok_kind[j] == TK_P {
            let v = tok_val[j];
            if v == P_RP {
                depth = depth + 1;
            } else if v == P_LP {
                if depth == 0 {
                    t0_open_at = j;
                    if j == 0 {
                        fail_at(1, 0);
                    }
                    let s = tok_val[j - 1];
                    if tok_kind[j - 1] != TK_IDENT || s <= S_CONTINUE {
                        return 1;
                    }
                    return t0_pure_call(s);
                }
                depth = depth - 1;
            }
        }
    }
    return 0;
}

// cmp r, n (n below 2^31); jae trap.
@total fn t0_bounds_reg(r: u64, n: u64) -> u64 {
    asm_byte(0x48 | (r >> 3));
    if r == 0 {
        asm_byte(0x3d);
    } else {
        asm_byte(0x81);
        asm_byte(0xf8 | (r & 7));
    }
    asm_u32(n);
    asm_jcc(CC_AE, t0_g_trap);
    return 0;
}

// gidx: whether a global array at address a whose elements are 2^sc bytes
// (sc 99: any other size) indexes as [index * 2^sc + disp32]: its address
// fits a disp32 with room for a field's offset (the hardware sums in 64
// bits, so the array itself may reach past 2^31).
@total fn t0_gidx_ok(a: u64, sc: u64) -> u64 {
    return sc != 99 && a < T0_AM_LIM;
}

// gidx: rax = [ix * 2^sc + a], the element of the global array at a
// (t0_gidx_ok) whose index is in register ix (0 rax, else a local's
// register or rcx), as a pending lea that folds into the load or store
// after it.
@total fn t0_gidx(ix: u64, sc: u64, a: u64) -> u64 {
    t0_lea(16, ix, sc, a);
    return 0;
}

// After "[": the index through "]", its check and the element address, for
// an array of n elements of sz bytes whose address is in rax, or (gb != 0)
// is the global address gb - 1 not emitted yet.
@rec(T0_DEPTH256) fn t0_index(dep: u64, gb0: u64, n: u64, sz: u64) -> u64 {
    if dep == 0 {
        t0_fail(48);
    }
    let gb = gb0;
    let sc = 99;
    if sz == 1 {
        sc = 0;
    } else if sz == 2 {
        sc = 1;
    } else if sz == 4 {
        sc = 2;
    } else if sz == 8 {
        sc = 3;
    }
    if gb != 0 {
        // gb > T0_AM_LIM is t0_gidx_ok's own bound, spelled out so the
        // checker sees disp + c * sz below fit.
        if gb > T0_AM_LIM || t0_gidx_ok(gb - 1, sc) == 0 {
            asm_mov_imm(RAX, gb - 1);
            gb = 0;
        }
    }
    let b = 0;
    let disp = 0;
    if gb != 0 {
        b = 16;
        disp = gb - 1;
    }
    let p = tp;
    if p >= T0_TOK2 {
        fail_at(1, 0);
    }
    let tk = tok_kind[p];
    if (tk == TK_NUM || tk == TK_IDENT) && tok_kind[p + 1] == TK_P && tok_val[p + 1] == P_RS {
        let v = tok_val[p];
        let d = 0;
        if tk == TK_IDENT && v > S_CONTINUE {
            d = gen_local(v);
        }
        let c = 0;
        if d == 0 {
            c = t0_cval(p);
        }
        if d == 0 && t0_cv_ok && c < n && c < 0x80000000 && sz < 0x80000000 && c * sz < 0x80000000 {
            tp = p + 2;
            if b == 16 && disp + c * sz >= T0_AM_LIM {
                // The element's address is past a disp32.
                asm_mov_imm(RAX, disp);
                b = 0;
                disp = 0;
            }
            t0_lea(b, 16, 0, disp + c * sz);
            return 0;
        }
        if d != 0 && n < 0x80000000 && sz < 0x80000000 {
            tp = p + 2;
            let u = t0_bm_get(d - 1);
            let r = rc_use(d - 1);
            let ir = 1;
            if r == 0 {
                // mov rcx, [rbp + disp32]
                asm_b3(0x48, 0x8b, 0x8d);
                asm_u32(d - 1);
            } else {
                ir = r - 1;
            }
            if u >= n && t0_pv_ix(p) == 0 && t0_hoist(tp, v, d, 1, 0, n) == 0 {
                t0_bounds_reg(ir, n);
                t0_bm_learn(d, 1, 0, n);
            }
            if sc != 99 && b == 16 {
                t0_gidx(ir, sc, disp);
            } else if sc != 99 {
                t0_lea(b, ir, sc, disp);
            } else {
                // imul rcx, ir, sz; add rax, rcx
                asm_byte(0x48 | (ir >> 3));
                asm_byte(0x69);
                asm_byte(0xc8 | (ir & 7));
                asm_u32(sz);
                asm_add_rax_rcx();
            }
            return 0;
        }
    }
    if gb == 0 {
        asm_push_rax();
    }
    let ad = t0_affine(tp);
    let am = t0_af_m;
    let ac = t0_af_c;
    let pvx = t0_pv_ix(p);
    if ad != 0 && pvx == 0 && t0_ub_bound(ad, am, ac) >= n {
        let h = tp;
        if h >= MAX_TOK {
            fail_at(1, 0);
        }
        t0_hoist(h, tok_val[h], ad, am, ac, n);
    }
    gen_value(gen_expr(dep - 1, 1));
    want_p(P_RS);
    if t0_ub_get() >= n && pvx == 0 {
        // Past the check, x * m + c < n bounds x.
        t0_bm_learn(ad, am, ac, n);
        if n < 0x80000000 {
            t0_bounds_reg(0, n);
        } else {
            asm_mov_imm(RCX, n);
            asm_cmp_rax_rcx();
            asm_jcc(CC_AE, t0_g_trap);
        }
    }
    if sc == 99 {
        asm_imul_rax_imm32(sz & ASM_M32);
        asm_pop_rcx();
        asm_add_rax_rcx();
    } else if gb != 0 {
        t0_gidx(0, sc, disp);
    } else {
        asm_pop_rcx();
        t0_lea(1, 0, sc, 0);
    }
    return 0;
}

// ---- expressions ----

// The binary operator at tp: its precedence level + 1, or 0.
@total fn gen_binop() -> u64 {
    if tp >= MAX_TOK {
        fail_at(1, 0);
    }
    if tok_kind[tp] != TK_P {
        return 0;
    }
    let p = tok_val[tp];
    if p == P_OROR {
        return 1;
    }
    if p == P_ANDAND {
        return 2;
    }
    if p == P_EQEQ || p == P_NE || p == P_LT || p == P_LE || p == P_GT || p == P_GE {
        return 3;
    }
    if p == P_PIPE {
        return 4;
    }
    if p == P_CARET {
        return 5;
    }
    if p == P_AMP {
        return 6;
    }
    if p == P_SHL || p == P_SHR {
        return 7;
    }
    if p == P_PLUS || p == P_MINUS {
        return 8;
    }
    if p == P_STAR || p == P_SLASH || p == P_PCT {
        return 9;
    }
    return 0;
}

// rax = rax op rcx.
// op itself when its operands commute (+ * & | ^ == !=), the comparison
// with its operands swapped (< > <= >=), else 0.
@total fn t0_op_comm(op: u64) -> u64 {
    if op == P_PLUS || op == P_STAR || op == P_AMP || op == P_PIPE || op == P_CARET || op == P_EQEQ || op == P_NE {
        return op;
    }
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
    return 0;
}

// The ops whose check the safety pass may prove away (sf_pvs at the op):
// + - * (no carry), / % (a divisor of at least 1), << >> (a count of at
// most 63).
@total fn t0_pvop(op: u64) -> u64 {
    return op == P_PLUS || op == P_MINUS || op == P_STAR || op == P_SLASH || op == P_PCT || op == P_SHL || op == P_SHR;
}

// Whether the intrinsic call whose "(" is just before token cs had its
// argument check proven (sf_pvs at the "(": store8's value at most 255,
// sar / rotl / rotr's count at most 63).
@total fn t0_pv_call(cs: u64) -> u64 {
    if cs < 1 || cs >= MAX_TOK {
        return 0;
    }
    return tok_kind[cs - 1] == TK_P && tok_val[cs - 1] == P_LP && t0_pv(cs - 1);
}

@total fn gen_op(op: u64) -> u64 {
    if (op == P_SLASH || op == P_PCT) && t0_nc {
        // proven divisor >= 1: xor edx, edx; div rcx (mov rax, rdx)
        asm_xor_edx_edx();
        asm_div_rcx();
        if op == P_PCT {
            asm_mov_rax_rdx();
        }
    } else if op == P_SHL && t0_nc {
        asm_shl_rax_cl();
    } else if op == P_SHR && t0_nc {
        asm_shr_rax_cl();
    } else if op == P_PLUS && t0_nc {
        asm_add_rax_rcx();
    } else if op == P_PLUS {
        asm_add_checked(t0_g_trap);
    } else if op == P_MINUS && t0_nc {
        asm_sub_rax_rcx();
    } else if op == P_MINUS {
        asm_sub_checked(t0_g_trap);
    } else if op == P_STAR && t0_nc {
        asm_mul_rcx();
    } else if op == P_STAR {
        asm_mul_checked(t0_g_trap);
    } else if op == P_SLASH {
        asm_divmod(0, t0_g_trap);
    } else if op == P_PCT {
        asm_divmod(1, t0_g_trap);
    } else if op == P_AMP {
        asm_and_rax_rcx();
    } else if op == P_PIPE {
        asm_or_rax_rcx();
    } else if op == P_CARET {
        asm_xor_rax_rcx();
    } else if op == P_SHL {
        asm_shift(1, t0_g_trap);
    } else if op == P_SHR {
        asm_shift(0, t0_g_trap);
    } else if op == P_EQEQ {
        asm_cmp_set(CC_E);
    } else if op == P_NE {
        asm_cmp_set(CC_NE);
    } else if op == P_LT {
        asm_cmp_set(CC_B);
    } else if op == P_LE {
        asm_cmp_set(ASM_CC_BE);
    } else if op == P_GT {
        asm_cmp_set(ASM_CC_A);
    } else {
        asm_cmp_set(CC_AE);
    }
    let cc = t0_op_cc(op);
    if cc != 99 {
        t0_cc_end = asm_len;
        t0_cc = cc;
    }
    return 0;
}

// ---- constant chains ----
// A chain of numbers and consts joined by + - * / % << >> & | ^ (and in
// parentheses) is folded to one immediate where it is an operand, as the
// parser folds a const's value (P::eval), but without failing: a fold that
// would overflow, divide by zero or shift by more than 63 is left to the
// code (which traps there as before). R3_PU - 16 is then cmp x, imm32,
// not mov ecx, R3_PU; sub rcx, 16; jb trap; cmp rax, rcx.
// t0_cx_d's result: 0 the first operand is no constant; 1 folded up to an
// operator below min, or to a token that is no operator; 2 folded up to an
// operator whose right operand is no constant, or does not fold (a prefix,
// which is still the left operand of that operator, as climbing is left
// to right). cx_v is the value and cx_t the token after the folded part.
var cx_v: u64;
var cx_t: u64;
var cf_ok: u64;
// The tokens of the simple right operand t0_simple_rhs found (1, or a
// folded chain's).
var t0_sr_n: u64;

// a op b, with cf_ok 0 where the code would trap.
@total fn t0_cfold(op: u64, a: u64, b: u64) -> u64 {
    cf_ok = 0;
    if op == P_PLUS {
        if a > T0_U64_MAX - b {
            return 0;
        }
        cf_ok = 1;
        return a + b;
    }
    if op == P_MINUS {
        if a < b {
            return 0;
        }
        cf_ok = 1;
        return a - b;
    }
    if op == P_STAR {
        if b != 0 && a > T0_U64_MAX / b {
            return 0;
        }
        cf_ok = 1;
        // the product fits (checked above): wmul does not wrap
        return wmul(a, b);
    }
    if op == P_SLASH || op == P_PCT {
        if b == 0 {
            return 0;
        }
        cf_ok = 1;
        if op == P_SLASH {
            return a / b;
        }
        return a % b;
    }
    if op == P_SHL || op == P_SHR {
        if b > 63 {
            return 0;
        }
        cf_ok = 1;
        if op == P_SHL {
            return a << b;
        }
        return a >> b;
    }
    cf_ok = 1;
    if op == P_AMP {
        return a & b;
    }
    if op == P_PIPE {
        return a | b;
    }
    if op == P_CARET {
        return a ^ b;
    }
    cf_ok = 0;
    return 0;
}

// A constant operand at t (a number, a const that is not a local, or a
// parenthesized chain), no postfix after it: 1 with cx_v and cx_t, or 0.
@rec(T0_DEPTH256) @total fn t0_cx_opnd(dep: u64, t: u64) -> u64 {
    if dep == 0 || t >= MAX_TOK - 2 {
        return 0;
    }
    let v = t0_cval(t);
    if t0_cv_ok {
        if t0_postfix_at(t + 1) {
            return 0;
        }
        cx_v = v;
        cx_t = t + 1;
        return 1;
    }
    if tok_kind[t] == TK_P && tok_val[t] == P_LP {
        if t0_cx_d(dep - 1, t + 1, 1) != 1 {
            return 0;
        }
        let e = cx_t;
        if e >= MAX_TOK - 2 || tok_kind[e] != TK_P || tok_val[e] != P_RP || t0_postfix_at(e + 1) {
            return 0;
        }
        cx_t = e + 1;
        return 1;
    }
    return 0;
}

// Climb a constant chain from token t at level min (the result above).
@rec(T0_DEPTH256) @total fn t0_cx_d(dep: u64, t: u64, min: u64) -> u64 {
    if dep == 0 {
        return 0;
    }
    if t0_cx_opnd(dep - 1, t) == 0 {
        return 0;
    }
    let v = cx_v;
    let e = cx_t;
    let it = 0;
    while it < MAX_TOK && e < MAX_TOK - 1 fuel MAX_TOK {
        it = it + 1;
        let lv = t0_level_at(e);
        if lv == 0 || lv < min {
            cx_v = v;
            cx_t = e;
            return 1;
        }
        if lv <= 3 {
            cx_v = v;
            cx_t = e;
            return 2;
        }
        let op = tok_val[e];
        if t0_cx_d(dep - 1, e + 1, lv + 1) != 1 {
            cx_v = v;
            cx_t = e;
            return 2;
        }
        let w = t0_cfold(op, v, cx_v);
        if cf_ok == 0 {
            cx_v = v;
            cx_t = e;
            return 2;
        }
        v = w;
        e = cx_t;
    }
    return 0;
}

// The constant chain at t, as a whole operand of an operator of level lv
// (it ends at an operator of level lv or below, or at no operator) and
// longer than one token: 1 with cx_v and cx_t, else 0.
@total fn t0_cx_whole(t: u64, lv: u64) -> u64 {
    if t >= MAX_TOK - 2 {
        return 0;
    }
    let lp = tok_kind[t] == TK_P && tok_val[t] == P_LP;
    if lp == 0 && t0_level_at(t + 1) <= lv {
        return 0;
    }
    if lv >= T0_U64_MAX {
        return 0;
    }
    if t0_cx_d(64, t, lv + 1) != 1 {
        return 0;
    }
    return cx_t > t + 1;
}

// A constant chain at tp longer than one token that gen_expr(min) can
// take as its first operand (folded at least that far): 1 with cx_v, cx_t.
@total fn t0_cx_lead(min: u64) -> u64 {
    let t = tp;
    if t >= MAX_TOK - 2 {
        fail_at(1, 0);
    }
    let lp = tok_kind[t] == TK_P && tok_val[t] == P_LP;
    if lp == 0 && t0_level_at(t + 1) < 4 {
        return 0;
    }
    if t0_cx_d(64, t, min) == 0 {
        return 0;
    }
    return cx_t > t + 1;
}

// Past the simple right operand (its t0_sr_n tokens).
@total fn t0_adv_sr() -> u64 {
    let n = t0_sr_n;
    let t = tp;
    if n == 0 || n >= MAX_TOK || t >= MAX_TOK - n {
        fail_at(1, 0);
    }
    tp = t + n;
    return 0;
}

// ---- immediate / memory right operands ----
// When a binary operator's right operand is a lone number, const or local
// (no postfix, and no tighter operator follows), it is used in place: an
// imm32 or [rbp + disp32] operand, or loaded straight into rcx, instead of
// push rax / eval / mov rcx, rax / pop rax. Traps are unchanged: add and
// sub still jc on the carry, shifts by a constant > 63 and every other
// case still go through gen_op.

// The simple right operand at tp for an operator of level lv: 1 = an
// immediate (r_sym holds the value), 2 = a local (r_sym holds disp), 4 or 5
// a global scalar (below), 0 = none.
@total fn t0_simple_rhs(lv: u64) -> u64 {
    let save = tp;
    if save >= MAX_TOK - 1 {
        fail_at(1, 0);
    }
    t0_sr_n = 1;
    let k = tok_kind[save];
    if k == TK_P && tok_val[save] == P_LP {
        // a parenthesized constant chain, (XE_SCALE - 1), is one immediate
        if t0_cx_whole(save, lv) {
            let pt = cx_t;
            if pt <= save {
                fail_at(1, 0);
            }
            r_sym = cx_v;
            t0_sr_n = pt - save;
            return 1;
        }
        return 0;
    }
    if k != TK_NUM && k != TK_IDENT {
        return 0;
    }
    tp = save + 1;
    let nlv = gen_binop();
    let p = tp;
    if p >= MAX_TOK {
        fail_at(1, 0);
    }
    let nk = tok_kind[p];
    let nv = tok_val[p];
    tp = save;
    if nlv > lv {
        // a constant chain (R3_PU - 16) is one immediate
        if t0_cx_whole(save, lv) {
            let ct = cx_t;
            if ct <= save {
                fail_at(1, 0);
            }
            r_sym = cx_v;
            t0_sr_n = ct - save;
            return 1;
        }
        return 0;
    }
    if nk == TK_P && (nv == P_LS || nv == P_DOT || nv == P_LP) {
        return 0;
    }
    if k == TK_NUM {
        r_sym = tok_val[save];
        return 1;
    }
    let s = tok_val[save];
    if s <= S_CONTINUE {
        return 0;
    }
    let d = gen_local(s);
    if d != 0 {
        r_sym = d - 1;
        return 2;
    }
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    if cn_def[s] {
        r_sym = cn_val[s];
        return 1;
    }
    // 4 a global u64, 5 a global u8 (r_sym holds its address).
    let g = t0_gscalar(s);
    if g != 0 {
        r_sym = gv_addr[s];
        return 3 + g;
    }
    return 0;
}

// The REX.W opcode of op rax, r/m64 (mem form) for op, or 0.
@total fn t0_op_rm(op: u64) -> u64 {
    if op == P_PLUS {
        return 0x03;
    }
    if op == P_MINUS {
        return 0x2b;
    }
    if op == P_AMP {
        return 0x23;
    }
    if op == P_PIPE {
        return 0x0b;
    }
    if op == P_CARET {
        return 0x33;
    }
    if op == P_EQEQ || op == P_NE || op == P_LT || op == P_LE || op == P_GT || op == P_GE {
        return 0x3b;
    }
    return 0;
}

// The condition code of a comparison operator, or 99.
@total fn t0_op_cc(op: u64) -> u64 {
    if op == P_EQEQ {
        return CC_E;
    }
    if op == P_NE {
        return CC_NE;
    }
    if op == P_LT {
        return CC_B;
    }
    if op == P_LE {
        return ASM_CC_BE;
    }
    if op == P_GT {
        return ASM_CC_A;
    }
    if op == P_GE {
        return CC_AE;
    }
    return 99;
}

// Proven sums and differences (tl0c/safety.tl, sf_pv_final): 1 while the
// + or - being emitted is one the checker proved cannot carry or borrow,
// so its jb trap is left out.
var t0_nc: u64;

// Whether the + or - at token t was proven not to carry or borrow
// (sf_pvs 4).
@total fn t0_pv(t: u64) -> u64 {
    if t >= MAX_TOK {
        return 0;
    }
    return sf_pvs[t] == 4;
}

// Whether the index starting at token p (after its "[") was proven in
// bounds (sf_pvs 4 at the "[").
@total fn t0_pv_ix(p: u64) -> u64 {
    if p == 0 {
        return 0;
    }
    return t0_pv(p - 1);
}

// After rax op= operand: the trap check or the comparison's setcc.
// Right after an address "e + C" whose + the checks proved (add rax,
// imm32 with no trap after it, nothing bound or emitted since): drops the
// add and returns C + 1, for the load or store to take as a displacement
// ([rax + disp32] sign-extends it as the add did, so the address is the
// same); else 0. When e (or the whole address) is a local in register r,
// t0_loc_load's mov rax, r just before goes too and the base is r
// (t0_ad_r = r + 1).
@total fn t0_ad_take() -> u64 {
    let al = asm_len;
    t0_ad_r = 0;
    if asm_bound_at == al + 1 {
        return 0;
    }
    let r0 = t0_rl_r;
    if t0_rl_end != 0 && t0_rl_end == al && al >= 3 && r0 < 16 && asm_code[al - 3] == (0x48 | ((r0 >> 3) << 2)) && asm_code[al - 2] == 0x89 && asm_code[al - 1] == (0xc0 | ((r0 & 7) << 3)) {
        // rax = r (a local's register) just before: [r] itself
        t0_rewind(al - 3);
        t0_rl_end = 0;
        t0_ad_r = r0 + 1;
        return 1;
    }
    if t0_ad_end == 0 || t0_ad_end != al || al < 6 {
        return 0;
    }
    if asm_code[al - 6] != 0x48 || asm_code[al - 5] != 0x05 {
        return 0;
    }
    let v = asm_code[al - 4] | (asm_code[al - 3] << 8) | (asm_code[al - 2] << 16) | (asm_code[al - 1] << 24);
    if v >= 0x80000000 {
        return 0;
    }
    t0_rewind(al - 6);
    t0_ad_end = 0;
    let r = t0_rl_r;
    if t0_rl_end != 0 && t0_rl_end == al - 6 && al >= 9 && r < 16 && asm_bound_at != al - 5 && asm_code[al - 9] == (0x48 | ((r >> 3) << 2)) && asm_code[al - 8] == 0x89 && asm_code[al - 7] == (0xc0 | ((r & 7) << 3)) {
        // rax = r; rax += C: [r + C] itself
        t0_rewind(al - 9);
        t0_rl_end = 0;
        t0_ad_r = r + 1;
    }
    return v + 1;
}

// The ModRM (mod 10: disp32) of [base + disp32] with reg field g, the SIB
// rsp and r12 need, and the displacement.
@total fn t0_ad_mem(g: u64, b: u64, v: u64) -> u64 {
    asm_byte(0x80 | ((g & 7) << 3) | (b & 7));
    if (b & 7) == 4 {
        asm_byte(0x24);
    }
    asm_u32(v);
    return 0;
}

// load64 / load8 / store64 / store8 / load32 / store32 at [base + v]
// (t0_ad_take's base: rax or t0_ad_r - 1): kind 0 mov rax, [m]; 1 movzx
// eax, byte [m]; 2 mov [m], rcx; 3 mov [m], cl; 4 mov eax, [m]; 5 mov [m],
// ecx; 6 movnti [m], rcx.
@total fn t0_ad_emit(kind: u64, v: u64) -> u64 {
    let b = 0;
    if t0_ad_r != 0 {
        b = t0_ad_r - 1;
    }
    if b >= 16 {
        fail_at(1, 0);
    }
    if kind == 0 {
        asm_rex(1, 0, b);
        asm_byte(0x8b);
        t0_ad_mem(0, b, v);
    } else if kind == 1 {
        asm_rex(0, 0, b);
        asm_b2(0x0f, 0xb6);
        t0_ad_mem(0, b, v);
    } else if kind == 2 {
        asm_rex(1, 1, b);
        asm_byte(0x89);
        t0_ad_mem(1, b, v);
    } else if kind == 4 {
        asm_rex(0, 0, b);
        asm_byte(0x8b);
        t0_ad_mem(0, b, v);
    } else if kind == 5 {
        asm_rex(0, 1, b);
        asm_byte(0x89);
        t0_ad_mem(1, b, v);
    } else if kind == 6 {
        asm_rex(1, 1, b);
        asm_b2(0x0f, 0xc3);
        t0_ad_mem(1, b, v);
    } else {
        asm_rex(0, 1, b);
        asm_byte(0x88);
        t0_ad_mem(1, b, v);
    }
    t0_ad_r = 0;
    return 0;
}

@total fn t0_op_tail(op: u64) -> u64 {
    if op == P_PLUS || op == P_MINUS {
        if t0_nc == 0 {
            asm_jcc(CC_B, t0_g_trap);
        }
        return 0;
    }
    let cc = t0_op_cc(op);
    if cc != 99 {
        asm_setcc(cc);
        asm_movzx_eax_al();
        t0_cc_end = asm_len;
        t0_cc = cc;
    }
    return 0;
}

// Jump to l when rax is false. Right after a comparison's setcc; movzx
// (nothing bound or emitted since) those 6 bytes are dropped and the
// comparison's flags jump directly: jcc (not cc), l.
@total fn t0_jfalse(l: u64) -> u64 {
    if t0_cc_end != 0 && t0_cc_end == asm_len {
        let al = asm_len;
        if al < 6 {
            fail_at(1, 0);
        }
        t0_rewind(al - 6);
        t0_cc_end = 0;
        asm_jcc(t0_cc ^ 1, l);
        return 0;
    }
    asm_test_rax();
    asm_jcc(CC_E, l);
    return 0;
}

// rax = (the local at d cc the simple operand of kind sk, value v): cmp
// the local itself with it; setcc; movzx.
@total fn t0_cmp_loc(d: u64, sk: u64, v: u64, cc: u64) -> u64 {
    if sk == 1 && v < 0x80000000 {
        // cmp x, imm32
        t0_loc_rmi(0x81, 7, d);
        asm_u32(v);
    } else {
        let s = 1;
        if sk == 1 {
            asm_mov_imm(RCX, v);
        } else if sk >= 4 {
            t0_gload(1, sk - 3, v);
        } else {
            let r = rc_use(v);
            if r == 0 {
                // mov rcx, [rbp + disp32] (counted twice, as t0_loc_rcx did)
                rc_bump(v);
                asm_b3(0x48, 0x8b, 0x8d);
                asm_u32(v);
            } else {
                s = r - 1;
            }
        }
        // cmp x, s
        t0_loc_rmw(0x39, d, s);
    }
    asm_setcc(cc);
    asm_movzx_eax_al();
    t0_cc_end = asm_len;
    t0_cc = cc;
    return 0;
}

// Jump to l when rax is true (t0_jfalse's twin).
@total fn t0_jtrue(l: u64) -> u64 {
    if t0_cc_end != 0 && t0_cc_end == asm_len {
        let al = asm_len;
        if al < 6 {
            fail_at(1, 0);
        }
        t0_rewind(al - 6);
        t0_cc_end = 0;
        asm_jcc(t0_cc, l);
        return 0;
    }
    asm_test_rax();
    asm_jcc(CC_NE, l);
    return 0;
}

// Jump to f when the condition at tp (an if's or a while's, ending at its
// "{" or fuel) is false. A chain of && with no || (or of || with no &&)
// outside parentheses jumps on each operand as it goes, in the same order
// and with the same short circuit, instead of making its 0 or 1 first.
@rec(T0_DEPTH256) fn t0_cond(dep: u64, f: u64) -> u64 {
    if dep == 0 {
        t0_fail(48);
    }
    t0_br_or(dep - 1, f, 0);
    return 0;
}

// Whether an && (w P_ANDAND) or || (w P_OROR) follows the operand at token
// t at its depth, before the condition or the parenthesized group ends.
@total fn t0_chain_more(t: u64, w: u64) -> u64 {
    let depth = 0;
    let i = t;
    while i < MAX_TOK && tok_kind[i] != TK_EOF fuel MAX_TOK {
        let kd = tok_kind[i];
        let v = tok_val[i];
        if depth >= MAX_TOK {
            fail_at(1, 0);
        }
        if kd == TK_P {
            if v == P_LP || v == P_LS {
                depth = depth + 1;
            } else if v == P_RP || v == P_RS {
                if depth == 0 {
                    return 0;
                }
                depth = depth - 1;
            } else if depth == 0 {
                if v == P_LB {
                    return 0;
                }
                if v == P_OROR {
                    return w == P_OROR;
                }
                if v == P_ANDAND && w == P_ANDAND {
                    return 1;
                }
            }
        } else if kd == TK_IDENT && v == S_FUEL && depth == 0 {
            return 0;
        }
        i = i + 1;
    }
    return 0;
}

// Whether the operand at tp is "(" X ")" alone: nothing after the ")"
// continues it (a postfix or an operator binding tighter than &&).
@total fn t0_group_at() -> u64 {
    let t = tp;
    if t >= MAX_TOK || tok_kind[t] != TK_P || tok_val[t] != P_LP {
        return 0;
    }
    let depth = 0;
    while t < MAX_TOK && tok_kind[t] != TK_EOF fuel MAX_TOK {
        if depth >= MAX_TOK || t >= MAX_TOK - 1 {
            fail_at(1, 0);
        }
        if tok_kind[t] == TK_P {
            let v = tok_val[t];
            if v == P_LP || v == P_LS {
                depth = depth + 1;
            } else if v == P_RP || v == P_RS {
                if depth == 0 {
                    return 0;
                }
                depth = depth - 1;
                if depth == 0 {
                    if v != P_RP || t0_postfix_at(t + 1) || t0_level_at(t + 1) >= 3 {
                        return 0;
                    }
                    return 1;
                }
            }
        }
        t = t + 1;
    }
    return 0;
}

// Jump to l when the condition at tp (an if's, a while's or a group's,
// ending at its "{", fuel or ")") is s (1 true, 0 false), else fall
// through. Its || and && chains jump on each operand as they go, in the
// same order and with the same short circuit, and so does an operand that
// is a parenthesized condition alone (t0_br_atom), instead of making a 0
// or 1 first. Bounds as gen_expr keeps them: what an operand after the
// first learns ends with its chain, and the conjuncts before an &&
// operand bound it (t0_cond_marks).
@rec(T0_DEPTH256) fn t0_br_or(dep: u64, l: u64, s: u64) -> u64 {
    if dep == 0 {
        t0_fail(48);
    }
    let bm0 = T0_NOB;
    let tl = 0;
    let steps = 0;
    while steps < MAX_TOK fuel MAX_TOK {
        let more = t0_chain_more(tp, P_OROR);
        if more && s == 0 {
            if tl == 0 {
                tl = asm_label();
            }
            t0_br_and(dep - 1, tl, 1);
        } else if more {
            t0_br_and(dep - 1, l, 1);
        } else {
            t0_br_and(dep - 1, l, s);
        }
        if bm0 == T0_NOB {
            bm0 = bm_n;
        } else {
            bm_n = bm0;
        }
        let got = eat_p(P_OROR);
        if got != more {
            fail_at(1, 0);
        }
        if got == 0 {
            break;
        }
        steps = steps + 1;
    }
    if bm0 != T0_NOB {
        bm_n = bm0;
    }
    if tl != 0 {
        asm_bind(tl);
        ic_ev(IC_SC, 0);
    }
    return 0;
}

// t0_br_or's && chain.
@rec(T0_DEPTH256) fn t0_br_and(dep: u64, l: u64, s: u64) -> u64 {
    if dep == 0 {
        t0_fail(48);
    }
    let bm0 = T0_NOB;
    let lf = 0;
    let cs = tp;
    let steps = 0;
    while steps < MAX_TOK fuel MAX_TOK {
        let more = t0_chain_more(tp, P_ANDAND);
        if more && s != 0 {
            if lf == 0 {
                lf = asm_label();
            }
            t0_br_atom(dep - 1, lf, 0);
        } else if more {
            t0_br_atom(dep - 1, l, 0);
        } else {
            t0_br_atom(dep - 1, l, s);
        }
        let e = tp;
        let got = eat_p(P_ANDAND);
        if got != more {
            fail_at(1, 0);
        }
        if got == 0 {
            break;
        }
        if bm0 == T0_NOB {
            bm0 = bm_n;
        }
        t0_cond_marks(cs, e);
        cs = tp;
        steps = steps + 1;
    }
    if bm0 != T0_NOB {
        bm_n = bm0;
    }
    if lf != 0 {
        asm_bind(lf);
        ic_ev(IC_SC, 0);
    }
    return 0;
}

// t0_br_or's operand: a parenthesized condition alone recurses.
@rec(T0_DEPTH256) fn t0_br_atom(dep: u64, l: u64, s: u64) -> u64 {
    if dep == 0 {
        t0_fail(48);
    }
    if t0_group_at() {
        want_p(P_LP);
        t0_br_or(dep - 1, l, s);
        want_p(P_RP);
        return 0;
    }
    gen_value(gen_expr(dep - 1, 3));
    if s {
        t0_jtrue(l);
    } else {
        t0_jfalse(l);
    }
    return 0;
}

// k when v == 2^k, else 64.
@total fn t0_log2(v: u64) -> u64 {
    if v == 0 || (v & wsub(v, 1)) != 0 {
        return 64;
    }
    let k = 0;
    while k < 63 && (v >> k) != 1 fuel 64 {
        k = k + 1;
    }
    return k;
}

// rax = rax * 2^k (k < 64) for rax at most u: shl rax, k, after a check
// that traps exactly when the product does not fit (rax >= 2^(64 - k)),
// none when u proves it fits.
@total fn t0_shl_mul(k: u64, u: u64) -> u64 {
    if k == 0 || k >= 64 {
        return 0;
    }
    if k == 1 && (u >> 63) != 0 && t0_nc == 0 {
        // add rax, rax; jc trap
        asm_b3(0x48, 0x01, 0xc0);
        asm_jcc(CC_B, t0_g_trap);
        return 0;
    }
    t0_mul_chk(k, u);
    // shl rax, k
    asm_b3(0x48, 0xc1, 0xe0);
    asm_byte(k);
    return 0;
}

// The check of rax * 2^k (0 < k < 64) for rax at most u, rax unchanged: a
// trap exactly when the product does not fit (rax >= 2^(64 - k)), none
// when u proves it fits or the checks did (t0_nc).
@total fn t0_mul_chk(k: u64, u: u64) -> u64 {
    if k == 0 || k >= 64 {
        return 0;
    }
    let s = 64 - k;
    if (u >> s) != 0 && t0_nc == 0 {
        if k == 1 {
            // bt rax, 63; jc trap
            asm_b3(0x48, 0x0f, 0xba);
            asm_b2(0xe0, 63);
            asm_jcc(CC_B, t0_g_trap);
            return 0;
        }
        if s < 31 {
            // cmp rax, 2^s; jae trap
            asm_b2(0x48, 0x3d);
            asm_u32(1 << s);
            asm_jcc(CC_AE, t0_g_trap);
        } else {
            // mov rcx, rax; shr rcx, s; jnz trap
            asm_b3(0x48, 0x89, 0xc1);
            asm_b3(0x48, 0xc1, 0xe9);
            asm_byte(s);
            asm_jcc(CC_NE, t0_g_trap);
        }
    }
    return 0;
}

// rax = rax / 2^k or rax % 2^k (k < 64): shr or and, exact (no divisor
// to check).
@total fn t0_pow2_divmod(op: u64, k: u64) -> u64 {
    if k >= 64 {
        fail_at(1, 0);
    }
    if k == 0 {
        if op == P_PCT {
            // xor eax, eax
            asm_b2(0x31, 0xc0);
        }
        return 0;
    }
    if op == P_SLASH {
        // shr rax, k
        asm_b3(0x48, 0xc1, 0xe8);
        asm_byte(k);
        return 0;
    }
    let m = (1 << k) - 1;
    if k < 32 {
        // and rax, imm32
        asm_b2(0x48, 0x25);
        asm_u32(m);
    } else if k == 32 {
        // mov eax, eax
        asm_b2(0x89, 0xc0);
    } else {
        // shl rax, 64 - k; shr rax, 64 - k
        asm_b3(0x48, 0xc1, 0xe0);
        asm_byte(64 - k);
        asm_b3(0x48, 0xc1, 0xe8);
        asm_byte(64 - k);
    }
    return 0;
}

// rax = rax / d or rax % d for a constant d (2 < d < 2^63, not a power of
// two) without div: q = x / d by a multiply (Granlund and Montgomery, 1994).
// With l = ceil(log2 d) and p = 63 + l, m = floor(2^p / d) + 1 < 2^64 and
// e = m * d - 2^p; when e <= 2^(l - 1), q = mulhi(x, m) >> (l - 1) for every
// x < 2^64 (their theorem 4.2), else with m = floor(2^64 (2^l - d) / d) + 1
// (the low word of the 65-bit magic), t = mulhi(x, m),
// q = (t + ((x - t) >> 1)) >> (l - 1) (their figure 4.1). The remainder is
// x - q * d. rcx keeps x; rdx holds the high half (as div used it).
@total fn t0_magic_divmod(op: u64, d: u64) -> u64 {
    if d < 3 || d >= 0x8000000000000000 {
        fail_at(1, 0);
    }
    let l = 0;
    while l < 63 && (1 << l) < d fuel 64 {
        l = l + 1;
    }
    if l < 2 || l > 63 {
        fail_at(1, 0);
    }
    // floor(r * 2^64 / d) for r < d, bit by bit: m, and the remainder in r
    let r = 1 << (l - 1);
    let m = 0;
    let i = 0;
    while i < 64 && r < d fuel 64 {
        r = r * 2;
        m = wadd(m, m);
        if r >= d {
            r = r - d;
            m = m | 1;
        }
        i = i + 1;
    }
    // r > 0 (d is not a power of two): m + 1 = ceil(2^p / d), e = d - r
    let fast = wsub(d, r) <= (1 << (l - 1));
    if !fast {
        r = wsub(1 << l, d);
        m = 0;
        i = 0;
        while i < 64 && r < d fuel 64 {
            r = r * 2;
            m = wadd(m, m);
            if r >= d {
                r = r - d;
                m = m | 1;
            }
            i = i + 1;
        }
    }
    if m == T0_NOB {
        fail_at(1, 0);
    }
    m = m + 1;
    // mov rcx, rax; mov rax, m; mul rcx
    asm_b3(0x48, 0x89, 0xc1);
    asm_mov_imm(RAX, m);
    asm_b3(0x48, 0xf7, 0xe1);
    if fast {
        // mov rax, rdx
        asm_b3(0x48, 0x89, 0xd0);
    } else {
        // mov rax, rcx; sub rax, rdx; shr rax, 1; add rax, rdx
        asm_b3(0x48, 0x89, 0xc8);
        asm_b3(0x48, 0x29, 0xd0);
        asm_b3(0x48, 0xd1, 0xe8);
        asm_b3(0x48, 0x01, 0xd0);
    }
    // shr rax, l - 1
    asm_b3(0x48, 0xc1, 0xe8);
    asm_byte(l - 1);
    if op == P_PCT {
        if d < 0x80000000 {
            asm_imul_rax_imm32(d);
        } else {
            // mov rdx, d; imul rax, rdx
            asm_mov_imm(RDX, d);
            asm_b2(0x48, 0x0f);
            asm_b2(0xaf, 0xc2);
        }
        // sub rcx, rax; mov rax, rcx
        asm_b3(0x48, 0x29, 0xc1);
        asm_b3(0x48, 0x89, 0xc8);
    }
    return 0;
}

// x % d == 0 or x % d != 0 (x in rax) for a constant d (2 < d < 2^63, not
// a power of two) without the remainder: with d = d0 * 2^k, d0 odd and inv
// its inverse mod 2^64, d divides x exactly when ror(x * inv, k) <=
// (2^64 - 1) / d (Granlund and Montgomery, 1994, section 9). At tp is the
// divisor's token; 1 when == or != and a lone 0 (nothing tighter after it)
// follow at a level min admits: the compare is emitted (rax = 0 or 1, its
// flags kept as a comparison's) and tp is past the 0. Else 0, nothing done.
@total fn t0_div_test(d: u64, min: u64) -> u64 {
    if min > 3 || d < 3 || d >= 0x8000000000000000 || t0_log2(d) < 64 {
        return 0;
    }
    let t = tp;
    if t >= MAX_TOK - 3 {
        fail_at(1, 0);
    }
    let cop = tok_val[t + 1];
    if tok_kind[t + 1] != TK_P || (cop != P_EQEQ && cop != P_NE) {
        return 0;
    }
    tp = t + 2;
    let srn = t0_sr_n;
    let sk = t0_simple_rhs(3);
    let z = r_sym;
    let zn = t0_sr_n;
    t0_sr_n = srn;
    tp = t;
    r_sym = d;
    if sk != 1 || z != 0 || zn != 1 {
        return 0;
    }
    let k = 0;
    let d0 = d;
    while (d0 & 1) == 0 && k < 63 fuel 64 {
        d0 = d0 >> 1;
        k = k + 1;
    }
    // Newton: inv = d0 is right mod 2^3, and each step doubles the bits.
    let inv = d0;
    let i = 0;
    while i < 5 fuel 5 {
        inv = wmul(inv, wsub(2, wmul(d0, inv)));
        i = i + 1;
    }
    if wmul(inv, d0) != 1 {
        fail_at(1, 0);
    }
    let lim = T0_NOB / d;
    // mov rcx, inv; imul rax, rcx
    asm_mov_imm(RCX, inv);
    asm_b2(0x48, 0x0f);
    asm_b2(0xaf, 0xc1);
    if k > 0 {
        // ror rax, k
        asm_b3(0x48, 0xc1, 0xc8);
        asm_byte(k);
    }
    if lim < 0x80000000 {
        // cmp rax, imm32
        asm_b2(0x48, 0x3d);
        asm_u32(lim);
    } else {
        // mov rcx, lim; cmp rax, rcx
        asm_mov_imm(RCX, lim);
        asm_b3(0x48, 0x39, 0xc8);
    }
    let cc = ASM_CC_BE;
    if cop == P_NE {
        cc = ASM_CC_A;
    }
    asm_setcc(cc);
    asm_movzx_eax_al();
    t0_cc_end = asm_len;
    t0_cc = cc;
    tp = t + 3;
    return 1;
}

// rax = rax op (the simple operand of kind sk, value v), rax at most lu.
@total fn t0_gen_op_simple(op: u64, sk: u64, v: u64, lu: u64) -> u64 {
    let rm = t0_op_rm(op);
    if sk == 1 && (op == P_STAR || op == P_SLASH || op == P_PCT) {
        let pk = t0_log2(v);
        if pk < 64 {
            if op == P_STAR {
                t0_shl_mul(pk, lu);
            } else {
                t0_pow2_divmod(op, pk);
            }
            return 0;
        }
        // a multiply by the reciprocal when the machine's DIV is slower
        // (tl0c/target_zen4.tl tz_div_by_mul)
        if op != P_STAR && v > 2 && v < 0x8000000000000000 && tz_div_by_mul() {
            t0_magic_divmod(op, v);
            return 0;
        }
    }
    if sk >= 4 {
        if sk == 4 && op == P_STAR {
            // mul qword [disp32]; jc trap
            asm_b3(0x48, 0xf7, 0x24);
            asm_byte(0x25);
            asm_u32(v);
            if t0_nc == 0 {
                asm_jcc(CC_B, t0_g_trap);
            }
            return 0;
        }
        if sk == 4 && rm != 0 {
            // op rax, [disp32]
            asm_b3(0x48, rm, 0x04);
            asm_byte(0x25);
            asm_u32(v);
            t0_op_tail(op);
            return 0;
        }
        t0_gload(1, sk - 3, v);
        gen_op(op);
        return 0;
    }
    if sk == 2 {
        if op == P_STAR {
            t0_loc_mul(v);
            return 0;
        }
        if rm != 0 {
            t0_loc_op(rm, v);
            t0_op_tail(op);
            return 0;
        }
        t0_loc_rcx(v);
        gen_op(op);
        return 0;
    }
    if op == P_AMP && v == 0xffffffff {
        // mov eax, eax
        asm_b2(0x89, 0xc0);
        return 0;
    }
    if v == 0 && (op == P_PLUS || op == P_MINUS || op == P_PIPE || op == P_CARET) {
        // x + 0, x - 0, x | 0, x ^ 0: x (no carry, so no trap)
        return 0;
    }
    if rm != 0 && v < 0x80000000 {
        // op rax, imm32: the rax-only opcode is rm + 2 (05 2d 25 0d 35 3d).
        asm_b2(0x48, rm + 2);
        asm_u32(v);
        let ae = asm_len;
        t0_op_tail(op);
        if op == P_PLUS && asm_len == ae {
            t0_ad_end = ae;
        }
        return 0;
    }
    if (op == P_SHL || op == P_SHR) && v < 64 {
        if op == P_SHL {
            asm_b3(0x48, 0xc1, 0xe0);
        } else {
            asm_b3(0x48, 0xc1, 0xe8);
        }
        asm_byte(v);
        return 0;
    }
    if v < 0x80000000 {
        // mov ecx, imm32
        asm_byte(0xb9);
        asm_u32(v);
    } else {
        asm_mov_imm(RCX, v);
    }
    gen_op(op);
    return 0;
}

// ---- right operands computed in rcx ----
// A binary operator's right operand S1 op S2 or (S1 op S2), S1 and S2 each a
// lone number, const or local and op one of & | ^ + - or a shift by a number
// below 64, with nothing binding tighter after it, is computed straight into
// rcx while rax keeps the left operand, instead of push rax / eval / mov
// rcx, rax / pop rax. S1 and S2 have no effects and cannot trap, and + and -
// trap on their carry right where the pushed form would.

var r2_k1: u64;
var r2_v1: u64;
var r2_op: u64;
var r2_k2: u64;
var r2_v2: u64;
var r2_end: u64;
// The token of r2_op.
var r2_ot: u64;

// Whether token t is a lone number, const or local (sa_k, sa_v as
// t0_simple_at sets them), whatever follows it.
@total fn t0_simple_tok(t: u64) -> u64 {
    if t >= MAX_TOK {
        fail_at(1, 0);
    }
    if tok_kind[t] == TK_NUM {
        sa_k = 1;
        sa_v = tok_val[t];
        return 1;
    }
    if tok_kind[t] != TK_IDENT || tok_val[t] <= S_CONTINUE {
        return 0;
    }
    let d = gen_local(tok_val[t]);
    if d != 0 {
        sa_k = 2;
        sa_v = d - 1;
        return 1;
    }
    let v = tok_val[t];
    if v >= SYM_CAP {
        fail_at(1, 0);
    }
    if cn_def[v] {
        sa_k = 1;
        sa_v = cn_val[v];
        return 1;
    }
    return 0;
}

// The binary operator level at token t (gen_binop's), or 0.
@total fn t0_level_at(t: u64) -> u64 {
    let save = tp;
    tp = t;
    let l = gen_binop();
    tp = save;
    return l;
}

// Whether token t starts a postfix ([, . or a call's ().
@total fn t0_postfix_at(t: u64) -> u64 {
    if t >= MAX_TOK {
        fail_at(1, 0);
    }
    if tok_kind[t] != TK_P {
        return 0;
    }
    let v = tok_val[t];
    return v == P_LS || v == P_DOT || v == P_LP;
}

// Whether the tokens at tp are such a right operand of an operator of
// level lv: r2_* hold its parts, r2_end the token after it.
@total fn t0_rhs2(lv: u64) -> u64 {
    let t = tp;
    if t >= MAX_TOK - 5 {
        fail_at(1, 0);
    }
    let par = 0;
    if tok_kind[t] == TK_P && tok_val[t] == P_LP {
        par = 1;
        t = t + 1;
    }
    if t0_simple_tok(t) == 0 {
        return 0;
    }
    r2_k1 = sa_k;
    r2_v1 = sa_v;
    let ol = t0_level_at(t + 1);
    if ol == 0 || (par == 0 && ol <= lv) {
        return 0;
    }
    let op = tok_val[t + 1];
    if !(op == P_AMP || op == P_PIPE || op == P_CARET || op == P_PLUS || op == P_MINUS || op == P_SHL || op == P_SHR) {
        return 0;
    }
    if t0_simple_tok(t + 2) == 0 {
        return 0;
    }
    r2_k2 = sa_k;
    r2_v2 = sa_v;
    if (op == P_SHL || op == P_SHR) && (r2_k2 != 1 || r2_v2 > 63) {
        return 0;
    }
    let e = t + 3;
    if par {
        if tok_kind[e] != TK_P || tok_val[e] != P_RP {
            return 0;
        }
        e = e + 1;
    }
    if t0_postfix_at(e) || t0_level_at(e) > lv {
        return 0;
    }
    r2_op = op;
    r2_ot = t + 1;
    r2_end = e;
    return 1;
}

// rcx = the simple operand of kind k (1 immediate, 2 local), value v.
@total fn t0_rcx_simple(k: u64, v: u64) -> u64 {
    if k == 2 {
        t0_loc_rcx(v);
    } else if v < 0x80000000 {
        // mov ecx, imm32
        asm_byte(0xb9);
        asm_u32(v);
    } else {
        asm_mov_imm(RCX, v);
    }
    return 0;
}

// rcx = the right operand t0_rhs2 found; tp moves past it.
@total fn t0_gen_rhs2() -> u64 {
    t0_rcx_simple(r2_k1, r2_v1);
    let op = r2_op;
    let v = r2_v2;
    if op == P_SHL || op == P_SHR {
        // shl / shr rcx, imm8
        if op == P_SHL {
            asm_b3(0x48, 0xc1, 0xe1);
        } else {
            asm_b3(0x48, 0xc1, 0xe9);
        }
        asm_byte(v);
    } else if r2_k2 == 2 {
        // op rcx, the local
        let rm = t0_op_rm(op);
        let r = rc_use(v);
        if r == 0 {
            asm_b3(0x48, rm, 0x8d);
            asm_u32(v);
        } else {
            r = r - 1;
            asm_rex(1, 1, r);
            asm_byte(rm);
            asm_byte(0xc8 | (r & 7));
        }
    } else if op == P_AMP && v == 0xffffffff {
        // mov ecx, ecx
        asm_b2(0x89, 0xc9);
    } else if v == 0 && (op == P_PLUS || op == P_MINUS || op == P_PIPE || op == P_CARET) {
        // rcx op 0 is rcx (no carry, so no trap)
        tp = r2_end;
        return 0;
    } else if v < 0x80000000 {
        // op rcx, imm32 (81 /ext: add 0, or 1, and 4, sub 5, xor 6)
        let ext = 0;
        if op == P_PIPE {
            ext = 1;
        } else if op == P_AMP {
            ext = 4;
        } else if op == P_MINUS {
            ext = 5;
        } else if op == P_CARET {
            ext = 6;
        }
        asm_b3(0x48, 0x81, 0xc1 | (ext << 3));
        asm_u32(v);
    } else {
        // mov rdx, v; op rcx, rdx
        asm_mov_imm(RDX, v);
        asm_b3(0x48, t0_op_rm(op), 0xca);
    }
    if (op == P_PLUS || op == P_MINUS) && t0_pv(r2_ot) == 0 {
        asm_jcc(CC_B, t0_g_trap);
    }
    tp = r2_end;
    return 0;
}

// ---- global elements as right operands ----
// A binary operator's right operand g[i], g a global array of u64 or u8
// below 2^31 and i a lone number, const or local (no postfix after the
// "]", nothing binding tighter after it), is loaded straight into rcx while
// rax keeps the left operand, instead of push rax / eval / mov rcx, rax /
// pop rax: rcx = i; cmp rcx, n; jae trap (left out when i is known or
// proven below n, as t0_index decides); mov rcx, [rcx * sz + g] (movzx for
// u8). A constant index below n is [g + i * sz] with no check. Nothing
// runs between the left operand and the element, so the check traps where
// the pushed form's did (every trap is the same ud2) and the load is the
// same one load.
var el_k: u64;
var el_v: u64;
var el_g: u64;
var el_n: u64;
var el_sz: u64;
var el_p: u64;
var el_end: u64;
var el_ka: u64;     // a constant index's address

// Whether the tokens at tp are such an operand of an operator of level
// lv: el_* hold its parts.
@total fn t0_rhs_el(lv: u64) -> u64 {
    let t = tp;
    if t >= MAX_TOK - 5 {
        fail_at(1, 0);
    }
    if tok_kind[t] != TK_IDENT || tok_val[t] <= S_CONTINUE {
        return 0;
    }
    if tok_kind[t + 1] != TK_P || tok_val[t + 1] != P_LS || tok_kind[t + 3] != TK_P || tok_val[t + 3] != P_RS {
        return 0;
    }
    let s = tok_val[t];
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    if gen_local(s) != 0 || cn_def[s] || gv_def[s] == 0 {
        return 0;
    }
    let gt = gv_ty[s];
    if gt >= MAX_TY {
        fail_at(1, 0);
    }
    if ty_kind[gt] != TYK_ARR {
        return 0;
    }
    let a = ty_a[gt];
    if a >= MAX_TY {
        fail_at(1, 0);
    }
    let sz = 0;
    if ty_kind[a] == TYK_U64 {
        sz = 8;
    } else if ty_kind[a] == TYK_U8 {
        sz = 1;
    } else {
        return 0;
    }
    let n = ty_b[gt];
    let g = gv_addr[s];
    if n == 0 || n >= 0x80000000 || g >= 0x80000000 || g + n * sz >= 0x80000000 {
        return 0;
    }
    if t0_simple_tok(t + 2) == 0 {
        return 0;
    }
    let ik = sa_k;
    let iv = sa_v;
    if ik == 1 && (iv >= n || iv >= 0x80000000) {
        return 0;
    }
    let e = t + 4;
    if t0_postfix_at(e) || t0_level_at(e) > lv {
        return 0;
    }
    el_k = ik;
    el_v = iv;
    el_g = g;
    el_ka = 0;
    if ik == 1 && iv < 0x80000000 && sz <= 8 {
        // below g + n * sz < 2^31
        el_ka = g + iv * sz;
    }
    el_n = n;
    el_sz = sz;
    el_p = t + 2;
    el_end = e;
    return 1;
}

// rcx = the element t0_rhs_el found; tp moves past it. Its bound (255 for
// u8, else none).
@total fn t0_gen_rhs_el() -> u64 {
    let ru = T0_NOB;
    if el_sz == 1 {
        ru = 255;
    }
    if el_k == 1 {
        // mov rcx, [g + i * sz] / movzx ecx, byte [g + i]
        if el_sz == 8 {
            asm_b3(0x48, 0x8b, 0x0c);
        } else {
            asm_b3(0x0f, 0xb6, 0x0c);
        }
        asm_byte(0x25);
        asm_u32(el_ka);
        tp = el_end;
        return ru;
    }
    let v = el_v;
    // the index's register: its own when the local lives in one, else rcx
    let r = rc_use(v);
    let ir = 1;
    if r == 0 {
        t0_loc_rcx(v);
    } else {
        ir = r - 1;
    }
    if ir >= 16 || ir == 4 {
        fail_at(1, 0);
    }
    if t0_bm_get(v) >= el_n && t0_pv_ix(el_p) == 0 {
        t0_bounds_reg(ir, el_n);
        t0_bm_learn(wadd(v, 1), 1, 0, el_n);
    }
    // mov rcx, [ir * 8 + g] / movzx ecx, byte [ir + g] (SIB, no base)
    let x = (ir >> 3) << 1;
    if el_sz == 8 {
        asm_b3(0x48 | x, 0x8b, 0x0c);
        asm_byte(0xc5 | ((ir & 7) << 3));
    } else {
        if x != 0 {
            asm_byte(0x40 | x);
        }
        asm_b3(0x0f, 0xb6, 0x0c);
        asm_byte(0x05 | ((ir & 7) << 3));
    }
    asm_u32(el_g);
    tp = el_end;
    return ru;
}

// ---- constant operands folded ----
// K1 op K2, both numbers or consts below 2^31 for the left (the imm32 just
// loaded) and any number or const for the right, op one of + - & | ^ >>
// and the comparisons, compiles to the one imm32 of its value when that
// is what the runtime op would give without trapping (no carry, no
// borrow, a shift count below 64); otherwise the op runs as before and
// traps where it did.
@total fn t0_cfold_at(lv: u64, op: u64, al: u64) -> u64 {
    if t0_im_end == 0 || t0_im_end != al || asm_bound_at == al + 1 || al < 5 || asm_code[al - 5] != 0xb8 {
        return 0;
    }
    let a = t0_im_v;
    let save = r_sym;
    if t0_simple_rhs(lv) != 1 {
        r_sym = save;
        return 0;
    }
    let b = r_sym;
    r_sym = save;
    let v = 0;
    if op == P_PLUS {
        if b > T0_U64_MAX - a {
            return 0;
        }
        v = a + b;
    } else if op == P_MINUS {
        if b > a {
            return 0;
        }
        v = a - b;
    } else if op == P_AMP {
        v = a & b;
    } else if op == P_PIPE {
        v = a | b;
    } else if op == P_CARET {
        v = a ^ b;
    } else if op == P_SHR {
        if b > 63 {
            return 0;
        }
        v = a >> b;
    } else if op == P_EQEQ {
        v = a == b;
    } else if op == P_NE {
        v = a != b;
    } else if op == P_LT {
        v = a < b;
    } else if op == P_LE {
        v = a <= b;
    } else if op == P_GT {
        v = a > b;
    } else if op == P_GE {
        v = a >= b;
    } else {
        return 0;
    }
    t0_rewind(al - 5);
    t0_im_end = 0;
    t0_ub_end = 0;
    t0_imm(v);
    return 1;
}

// The condition code cc with its operands swapped (a cc b == b cc' a).
@total fn t0_cc_swap(cc: u64) -> u64 {
    if cc == CC_B {
        return ASM_CC_A;
    }
    if cc == ASM_CC_A {
        return CC_B;
    }
    if cc == CC_AE {
        return ASM_CC_BE;
    }
    if cc == ASM_CC_BE {
        return CC_AE;
    }
    return cc;
}

// ---- borrows and carries from a comparison ----
// x - (a cmp b), x + (a cmp b), wsub(x, a cmp b) and wadd(x, a cmp b),
// with a or b a local, the other a lone number, const or local, and cmp
// one of < > <= >=: a and b are compared so the carry flag is the
// comparison's value (a cmc after it for <= and >=), and sbb rax, 0 or
// adc rax, 0 takes it with x still in rax, instead of making the 0 or 1 and
// subtracting or adding it. - and + still trap on their borrow or carry:
// jc right after, as sub and add do.

// The comparison: the local's displacement, the other operand (kind 1 a
// number, 2 a local, value) and the condition with the local on the left.
var cf_d: u64;
var cf_k: u64;
var cf_v: u64;
var cf_cc: u64;

// Whether tokens t.. are such a comparison then ")".
@total fn t0_cf_at(t: u64) -> u64 {
    if t >= MAX_TOK - 4 {
        fail_at(1, 0);
    }
    if tok_kind[t + 1] != TK_P || tok_kind[t + 3] != TK_P || tok_val[t + 3] != P_RP {
        return 0;
    }
    let cc = t0_op_cc(tok_val[t + 1]);
    if cc == 99 || cc == CC_E || cc == CC_NE {
        return 0;
    }
    if t0_simple_tok(t) == 0 {
        return 0;
    }
    let k1 = sa_k;
    let v1 = sa_v;
    if t0_simple_tok(t + 2) == 0 {
        return 0;
    }
    if k1 == 2 {
        cf_d = v1;
        cf_k = sa_k;
        cf_v = sa_v;
        cf_cc = cc;
        return 1;
    }
    if sa_k == 2 {
        cf_d = sa_v;
        cf_k = k1;
        cf_v = v1;
        cf_cc = t0_cc_swap(cc);
        return 1;
    }
    return 0;
}

// Whether the right operand at tp of an operator of level lv is
// "(" such a comparison ")" with nothing after it binding tighter.
@total fn t0_cfp_at(lv: u64) -> u64 {
    let t = tp;
    if t >= MAX_TOK - 6 {
        fail_at(1, 0);
    }
    if tok_kind[t] != TK_P || tok_val[t] != P_LP || t0_cf_at(t + 1) == 0 {
        return 0;
    }
    if t0_postfix_at(t + 5) || t0_level_at(t + 5) > lv {
        return 0;
    }
    return 1;
}

// CF = the comparison t0_cf_at found; rax is kept.
@total fn t0_cf_emit() -> u64 {
    let cc = cf_cc;
    let d = cf_d;
    if cc == CC_B || cc == CC_AE {
        // cmp the local, the operand: CF = local < operand
        if cf_k == 1 && cf_v < 0x80000000 {
            t0_loc_rmi(0x81, 7, d);
            asm_u32(cf_v);
        } else {
            t0_rcx_simple(cf_k, cf_v);
            t0_loc_rmw(0x39, d, RCX);
        }
    } else {
        // rcx = the operand; cmp rcx, the local: CF = operand < local
        t0_rcx_simple(cf_k, cf_v);
        let r = rc_use(d);
        if r == 0 {
            asm_b3(0x48, 0x3b, 0x8d);
            asm_u32(d);
        } else {
            r = r - 1;
            asm_rex(1, r, RCX);
            asm_byte(0x39);
            asm_byte(0xc1 | ((r & 7) << 3));
        }
    }
    if cc == CC_AE || cc == ASM_CC_BE {
        // cmc
        asm_byte(0xf5);
    }
    return 0;
}

// rax = rax - CF (sub 1) or rax + CF: sbb rax, 0 / adc rax, 0.
@total fn t0_cf_take(sub: u64) -> u64 {
    if sub {
        asm_b2(0x48, 0x83);
        asm_b2(0xd8, 0x00);
    } else {
        asm_b2(0x48, 0x83);
        asm_b2(0xd0, 0x00);
    }
    return 0;
}

// ---- scaled locals and loads as right operands ----
// A right operand k * x or x * k (x a local, k a number or const 2^j with
// 0 < j < 64), or load64(x), load64(x + c), load8(x) or load8(x + c) (x a
// local, c a number or const below 2^31), alone or in parentheses and with
// nothing after it binding tighter, is computed straight into rcx while
// rax keeps the left operand; a load64 under an operator with a memory
// form is that operator's memory operand ([x + c] with x in its register).
// k * x keeps t0_shl_mul's check (on rcx, with rdx as its scratch) and
// x + c its carry trap, unless proven.

// 1 k * x, 2 load64, 3 load8; x's displacement; j or c; the * or + token
// (0 none); the token after the operand; rcx's bound.
var r3_kind: u64;
var r3_d: u64;
var r3_j: u64;
var r3_ot: u64;
var r3_end: u64;
var r3_u: u64;

// Whether the tokens at tp are such a right operand of an operator of
// level lv.
@total fn t0_rhs3(lv: u64) -> u64 {
    let t = tp;
    if t >= MAX_TOK - 8 {
        fail_at(1, 0);
    }
    let par = 0;
    if tok_kind[t] == TK_P && tok_val[t] == P_LP {
        par = 1;
        t = t + 1;
    }
    let e = 0;
    let s = 0;
    if tok_kind[t] == TK_IDENT {
        s = tok_val[t];
    }
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    if (s == S_LOAD64 || s == S_LOAD8) && fn_def[s] == 0 && gen_local(s) == 0 {
        if tok_kind[t + 1] != TK_P || tok_val[t + 1] != P_LP {
            return 0;
        }
        if t0_simple_tok(t + 2) == 0 || sa_k != 2 {
            return 0;
        }
        r3_d = sa_v;
        r3_kind = 2;
        if s == S_LOAD8 {
            r3_kind = 3;
        }
        if tok_kind[t + 3] != TK_P {
            return 0;
        }
        if tok_val[t + 3] == P_RP {
            r3_j = 0;
            r3_ot = 0;
            e = t + 4;
        } else if tok_val[t + 3] == P_PLUS {
            if t0_simple_tok(t + 4) == 0 || sa_k != 1 || sa_v >= 0x80000000 {
                return 0;
            }
            if tok_kind[t + 5] != TK_P || tok_val[t + 5] != P_RP {
                return 0;
            }
            r3_j = sa_v;
            r3_ot = t + 3;
            e = t + 6;
        } else {
            return 0;
        }
    } else {
        if t0_simple_tok(t) == 0 {
            return 0;
        }
        let k1 = sa_k;
        let v1 = sa_v;
        if tok_kind[t + 1] != TK_P || tok_val[t + 1] != P_STAR || (par == 0 && lv >= 9) {
            return 0;
        }
        if t0_simple_tok(t + 2) == 0 {
            return 0;
        }
        let c = 0;
        if k1 == 1 && sa_k == 2 {
            c = v1;
            r3_d = sa_v;
        } else if k1 == 2 && sa_k == 1 {
            c = sa_v;
            r3_d = v1;
        } else {
            return 0;
        }
        let j = t0_log2(c);
        if j == 0 || j >= 64 {
            return 0;
        }
        r3_kind = 1;
        r3_j = j;
        r3_ot = t + 1;
        e = t + 3;
    }
    if par {
        if tok_kind[e] != TK_P || tok_val[e] != P_RP {
            return 0;
        }
        e = e + 1;
    }
    if t0_postfix_at(e) || t0_level_at(e) > lv {
        return 0;
    }
    r3_end = e;
    return 1;
}

// Whether the tokens at tp are a right operand x * y of an operator of
// level lv, the * proven not to overflow (so imul's low half is the
// product and nothing traps), x a lone number, const or local or one of
// t0_rhs2's parenthesized forms, y a lone number, const or local, not both
// numbers: r3_kind 4, r3_d x's first token, r3_ot the *, r3_j y's token.
@total fn t0_rhs4(lv: u64) -> u64 {
    let t = tp;
    if t >= MAX_TOK - 8 || lv >= 9 {
        return 0;
    }
    let ot = 0;
    let k1 = 0;
    if tok_kind[t] == TK_P && tok_val[t] == P_LP {
        if t0_rhs2(9) == 0 {
            return 0;
        }
        ot = r2_end;
    } else {
        if t0_simple_tok(t) == 0 {
            return 0;
        }
        k1 = sa_k;
        ot = t + 1;
    }
    if ot >= MAX_TOK - 3 {
        fail_at(1, 0);
    }
    if tok_kind[ot] != TK_P || tok_val[ot] != P_STAR || t0_pv(ot) == 0 {
        return 0;
    }
    if t0_simple_tok(ot + 1) == 0 || (k1 == 1 && sa_k == 1) {
        return 0;
    }
    if sa_k == 1 && sa_v >= 0x80000000 {
        return 0;
    }
    let e = ot + 2;
    if t0_postfix_at(e) || t0_level_at(e) > lv {
        return 0;
    }
    r3_kind = 4;
    r3_d = t;
    r3_ot = ot;
    r3_j = ot + 1;
    r3_end = e;
    return 1;
}

// REX.W, opcode op (one byte, or 0x0f then op2 when op2 != 0) and the
// ModRM (with SIB for r12 and rsp) of reg, [base + disp] (disp < 2^31).
@total fn t0_mrm(op: u64, op2: u64, reg: u64, base: u64, disp: u64) -> u64 {
    asm_rex(1, reg, base);
    asm_byte(op);
    if op2 != 0 {
        asm_byte(op2);
    }
    let r = (reg & 7) << 3;
    let b = base & 7;
    let m = 0x80;
    if disp == 0 && b != RBP {
        m = 0;
    } else if disp <= 127 {
        m = 0x40;
    }
    asm_byte(m | r | b);
    if b == RSP {
        asm_byte(0x24);
    }
    if m == 0x40 {
        asm_byte(disp);
    } else if m == 0x80 {
        asm_u32(disp);
    }
    return 0;
}

// rcx = the right operand t0_rhs3 found (r3_u its bound), or, for a load64
// under an operator with a memory form, rax op= it here; 1 then. tp moves
// past it.
@total fn t0_gen_rhs3(op: u64) -> u64 {
    let d = r3_d;
    tp = r3_end;
    r3_u = T0_NOB;
    if r3_kind == 4 {
        // rcx = x; imul rcx, y
        let e = r3_end;
        let yt = r3_j;
        if d >= MAX_TOK {
            fail_at(1, 0);
        }
        if tok_kind[d] == TK_P {
            tp = d;
            if t0_rhs2(9) == 0 {
                fail_at(1, 0);
            }
            t0_gen_rhs2();
        } else {
            if t0_simple_tok(d) == 0 {
                fail_at(1, 0);
            }
            t0_rcx_simple(sa_k, sa_v);
        }
        if t0_simple_tok(yt) == 0 {
            fail_at(1, 0);
        }
        if sa_k == 1 {
            // imul rcx, rcx, imm32
            asm_b3(0x48, 0x69, 0xc9);
            asm_u32(sa_v);
        } else {
            // imul rcx, y
            let r = rc_use(sa_v);
            if r == 0 {
                asm_b2(0x48, 0x0f);
                asm_b2(0xaf, 0x8d);
                asm_u32(sa_v);
            } else {
                r = r - 1;
                asm_rex(1, RCX, r);
                asm_b2(0x0f, 0xaf);
                asm_byte(0xc8 | (r & 7));
            }
        }
        tp = e;
        return 0;
    }
    if r3_kind == 1 {
        t0_loc_rcx(d);
        let u = t0_bm_get(d);
        let k = r3_j;
        if k == 0 || k >= 64 {
            fail_at(1, 0);
        }
        let s = 64 - k;
        r3_u = t0_ub_op(P_STAR, u, 1 << k, 1);
        if (u >> s) != 0 && t0_pv(r3_ot) == 0 {
            if k == 1 {
                // add rcx, rcx; jc trap
                asm_b3(0x48, 0x01, 0xc9);
                asm_jcc(CC_B, t0_g_trap);
                return 0;
            }
            if s < 31 {
                // cmp rcx, 2^s; jae trap
                asm_b3(0x48, 0x81, 0xf9);
                asm_u32(1 << s);
                asm_jcc(CC_AE, t0_g_trap);
            } else {
                // mov rdx, rcx; shr rdx, s; jnz trap
                asm_b3(0x48, 0x89, 0xca);
                asm_b3(0x48, 0xc1, 0xea);
                asm_byte(s);
                asm_jcc(CC_NE, t0_g_trap);
            }
        }
        // shl rcx, k
        asm_b3(0x48, 0xc1, 0xe1);
        asm_byte(k);
        return 0;
    }
    let c = r3_j;
    if c >= 0x80000000 {
        fail_at(1, 0);
    }
    let r = rc_use(d);
    let base = RCX;
    if r3_ot != 0 && t0_pv(r3_ot) == 0 {
        // rcx = x + c; jc trap
        if r == 0 {
            asm_b3(0x48, 0x8b, 0x8d);
            asm_u32(d);
        } else {
            asm_rex(1, RCX, r - 1);
            asm_byte(0x8b);
            asm_byte(0xc8 | ((r - 1) & 7));
        }
        if c != 0 {
            asm_b3(0x48, 0x81, 0xc1);
            asm_u32(c);
            asm_jcc(CC_B, t0_g_trap);
        }
        c = 0;
    } else if r == 0 {
        // rcx = x
        asm_b3(0x48, 0x8b, 0x8d);
        asm_u32(d);
    } else {
        base = r - 1;
    }
    if r3_kind == 3 {
        // movzx ecx, byte [base + c]
        t0_mrm(0x0f, 0xb6, RCX, base, c);
        r3_u = 255;
        return 0;
    }
    let rm = t0_op_rm(op);
    if op == P_STAR {
        // mul qword [base + c]; jc trap
        t0_mrm(0xf7, 0, 4, base, c);
        if t0_nc == 0 {
            asm_jcc(CC_B, t0_g_trap);
        }
        return 1;
    }
    if rm != 0 {
        // op rax, [base + c]
        t0_mrm(rm, 0, RAX, base, c);
        t0_op_tail(op);
        return 1;
    }
    // mov rcx, [base + c]
    t0_mrm(0x8b, 0, RCX, base, c);
    return 0;
}

// Whether the argument at token t is a t0_rhs3 form followed by ")".
@total fn t0_rhs3_arg(t: u64) -> u64 {
    let save = tp;
    tp = t;
    let ok = t0_rhs3(0) || t0_rhs4(0);
    tp = save;
    if ok == 0 {
        return 0;
    }
    let e = r3_end;
    if e >= MAX_TOK {
        fail_at(1, 0);
    }
    return tok_kind[e] == TK_P && tok_val[e] == P_RP;
}

// ---- rotations ----
// (x << k) op (x >> m) or (x >> m) op (x << k), x a local, k + m = 64 with
// 0 < k < 64, op one of | ^ + (the halves share no bit, so + cannot carry),
// at the start of an expression that takes op and with nothing after it
// that binds tighter than op, is rol x, k.

// Whether the tokens at tp are such a rotation for gen_expr(min): its
// left-rotate count, or 0; sa_v holds x's displacement.
@total fn t0_rot_at(min: u64) -> u64 {
    let t = tp;
    let i = 0;
    if t >= MAX_TOK - 12 {
        fail_at(1, 0);
    }
    while i < 12 fuel 12 {
        if tok_kind[t + i] == TK_EOF {
            return 0;
        }
        i = i + 1;
    }
    if t >= MAX_TOK {
        fail_at(1, 0);
    }
    if !(tok_kind[t] == TK_P && tok_val[t] == P_LP && tok_kind[t + 4] == TK_P && tok_val[t + 4] == P_RP) {
        return 0;
    }
    if t >= MAX_TOK - 6 {
        fail_at(1, 0);
    }
    if !(tok_kind[t + 6] == TK_P && tok_val[t + 6] == P_LP && tok_kind[t + 10] == TK_P && tok_val[t + 10] == P_RP) {
        return 0;
    }
    if t >= MAX_TOK - 1 {
        fail_at(1, 0);
    }
    if tok_kind[t + 1] != TK_IDENT || tok_kind[t + 7] != TK_IDENT || tok_val[t + 1] != tok_val[t + 7] {
        return 0;
    }
    if t >= MAX_TOK - 3 {
        fail_at(1, 0);
    }
    if tok_kind[t + 3] != TK_NUM || tok_kind[t + 9] != TK_NUM || tok_kind[t + 2] != TK_P || tok_kind[t + 8] != TK_P {
        return 0;
    }
    if t >= MAX_TOK - 2 {
        fail_at(1, 0);
    }
    let s1 = tok_val[t + 2];
    if t >= MAX_TOK - 8 {
        fail_at(1, 0);
    }
    let s2 = tok_val[t + 8];
    let n1 = tok_val[t + 3];
    if t >= MAX_TOK - 9 {
        fail_at(1, 0);
    }
    let n2 = tok_val[t + 9];
    let k = 0;
    if s1 == P_SHL && s2 == P_SHR {
        k = n1;
    } else if s1 == P_SHR && s2 == P_SHL {
        k = n2;
    } else {
        return 0;
    }
    if n1 == 0 || n1 > 63 || n2 == 0 || n2 > 63 || n1 + n2 != 64 {
        return 0;
    }
    if t >= MAX_TOK - 5 {
        fail_at(1, 0);
    }
    let op = tok_val[t + 5];
    if tok_kind[t + 5] != TK_P || !(op == P_PIPE || op == P_CARET || op == P_PLUS) {
        return 0;
    }
    let lv = t0_level_at(t + 5);
    if lv < min || t0_postfix_at(t + 11) || t0_level_at(t + 11) > lv {
        return 0;
    }
    if t0_simple_tok(t + 1) == 0 || sa_k != 2 {
        return 0;
    }
    return k;
}

// Steps tp past one token.
@total fn t0_adv() -> u64 {
    let t = tp;
    if t >= MAX_TOK {
        fail_at(1, 0);
    }
    tp = t + 1;
    return 0;
}

// Precedence climbing (levels shifted by one: gen_expr(1) is stage0's
// expr(0)); a lazy result.
@rec(T0_DEPTH256) fn gen_expr(dep: u64, min: u64) -> u64 {
    if dep == 0 {
        t0_fail(48);
    }
    t0_deep();
    // The left of && holds while its right runs: the bounds its conjuncts
    // give (t0_cond_marks) last until a || or the end, and so do bounds
    // learned in a right operand (it may not run).
    let bm0 = T0_NOB;
    let cs = tp;
    let k = K_VAL;
    let rot = 0;
    let lx = 0;
    if min <= 8 && t0_lx_at() {
        // a sum one lea computes
        lx = 1;
        t0_lx_emit(dep - 1);
    } else {
        rot = t0_rot_at(min);
    }
    if lx {
        k = K_VAL;
    } else if rot != 0 {
        // rax = x; rol rax, k
        t0_loc_load(sa_v);
        asm_b3(0x48, 0xc1, 0xc0);
        asm_byte(rot);
        let rt = tp;
        if rt >= MAX_TOK - 11 {
            fail_at(1, 0);
        }
        tp = rt + 11;
    } else if t0_cx_lead(min) {
        // a leading constant chain, folded
        t0_imm(cx_v);
        tp = cx_t;
    } else {
        k = gen_unary(dep - 1);
    }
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
            if bm0 == T0_NOB {
                bm0 = bm_n;
            }
            if op == P_ANDAND {
                t0_cond_marks(cs, tp - 1);
            } else {
                bm_n = bm0;
            }
            cs = tp;
            let short = asm_label();
            let end = asm_label();
            gen_value(k);
            if t0_cc_end != 0 && t0_cc_end == asm_len {
                // Right after a comparison's setcc; movzx: jump on its
                // flags (as t0_jfalse).
                let al = asm_len;
                if al < 6 {
                    fail_at(1, 0);
                }
                t0_rewind(al - 6);
                t0_cc_end = 0;
                if op == P_ANDAND {
                    asm_jcc(t0_cc ^ 1, short);
                } else {
                    asm_jcc(t0_cc, short);
                }
            } else {
                asm_test_rax();
                if op == P_ANDAND {
                    asm_jcc(CC_E, short);
                } else {
                    asm_jcc(CC_NE, short);
                }
            }
            gen_value(gen_expr(dep - 1, lv + 1));
            // A comparison's result is already 0 or 1.
            if !(t0_cc_end != 0 && t0_cc_end == asm_len) {
                asm_truthy();
            }
            asm_jmp(end);
            asm_bind(short);
            ic_ev(IC_SC, 0);
            if op == P_ANDAND {
                asm_mov_imm(RAX, 0);
            } else {
                asm_mov_imm(RAX, 1);
            }
            asm_bind(end);
        } else {
            // A local on the left can be loaded after the right operand: a
            // tl0 expression cannot change a local (calls cannot reach the
            // caller's frame), and the load cannot trap.
            let ld = 0;
            if k == T0_K_NAME {
                ld = gen_local(r_sym);
            }
            let sk = 0;
            let comm = op == P_PLUS || op == P_AMP || op == P_PIPE || op == P_CARET || op == P_STAR;
            let lu = T0_NOB;
            // 2^pk * r: the immediate just loaded is dropped, r computed in
            // rax and shifted (t0_shl_mul).
            let pk = 64;
            if ld == 0 {
                gen_value(k);
                lu = t0_ub_get();
                let al = asm_len;
                if t0_cfold_at(lv, op, al) {
                    // folded to one imm: only the operand's token is left
                    sk = 3;
                    pk = 64;
                } else if op == P_STAR && t0_im_end != 0 && t0_im_end == al && asm_bound_at != al + 1 && al >= 5 && asm_code[al - 5] == 0xb8 {
                    pk = t0_log2(t0_im_v);
                    if pk < 64 {
                        t0_rewind(al - 5);
                        t0_im_end = 0;
                        t0_ub_end = 0;
                    }
                }
                if pk == 64 && sk != 3 {
                    sk = t0_simple_rhs(lv);
                }
            } else {
                lu = t0_bm_get(ld - 1);
                sk = t0_simple_rhs(lv);
                if sk != 0 {
                    if op == P_AMP && sk == 1 && r_sym == 0xffffffff {
                        // mov eax, the local's low half
                        t0_loc_load32(ld - 1);
                        sk = 3;
                    } else if t0_op_cc(op) != 99 {
                        // cmp the local, the operand (rax is the setcc's)
                        t0_cmp_loc(ld - 1, sk, r_sym, t0_op_cc(op));
                        sk = 3;
                    } else {
                        t0_loc_load(ld - 1);
                    }
                    ld = 0;
                } else if comm == 0 && (t0_rhs2(lv) || (t0_op_cc(op) == 99 && t0_rhs3(lv)) || (op == P_MINUS && t0_cfp_at(lv))) {
                    t0_loc_load(ld - 1);
                    ld = 0;
                }
            }
            if pk < 64 {
                gen_value(gen_expr(dep - 1, lv + 1));
                let ru = t0_ub_get();
                t0_nc = t0_pv(ot);
                t0_shl_mul(pk, ru);
                t0_nc = 0;
                t0_ub_fin(op, lu, ru, 0);
            } else if sk == 3 {
                t0_adv_sr();
            } else if ld != 0 {
                gen_value(gen_expr(dep - 1, lv + 1));
                let ru = t0_ub_get();
                let rm = t0_op_rm(op);
                let cc = t0_op_cc(op);
                if op == P_STAR {
                    t0_nc = t0_pv(ot);
                    t0_loc_mul(ld - 1);
                    t0_nc = 0;
                } else if comm {
                    t0_loc_op(rm, ld - 1);
                    t0_nc = t0_pvop(op) && t0_pv(ot);
                    t0_op_tail(op);
                    t0_nc = 0;
                } else if cc != 99 {
                    // cmp rax, the local: the operands swapped.
                    t0_loc_op(rm, ld - 1);
                    cc = t0_cc_swap(cc);
                    asm_setcc(cc);
                    asm_movzx_eax_al();
                    t0_cc_end = asm_len;
                    t0_cc = cc;
                } else {
                    asm_mov_rcx_rax();
                    t0_loc_load(ld - 1);
                    gen_op(op);
                }
                t0_ub_fin(op, lu, ru, 0);
            } else if sk == 0 && t0_rhs2(lv) {
                t0_gen_rhs2();
                t0_nc = t0_pvop(op) && t0_pv(ot);
                gen_op(op);
                t0_nc = 0;
            } else if sk == 0 && (op == P_PLUS || op == P_MINUS) && t0_cfp_at(lv) {
                // x - (a cmp b) / x + (a cmp b): cmp; sbb / adc rax, 0; jc
                t0_cf_emit();
                t0_cf_take(op == P_MINUS);
                if t0_pv(ot) == 0 {
                    asm_jcc(CC_B, t0_g_trap);
                }
                let ct = tp;
                if ct >= MAX_TOK - 5 {
                    fail_at(1, 0);
                }
                tp = ct + 5;
                t0_ub_fin(op, lu, 1, 0);
            } else if sk == 0 && (t0_rhs3(lv) || t0_rhs4(lv)) {
                t0_nc = (op == P_PLUS || op == P_MINUS || op == P_STAR) && t0_pv(ot);
                if t0_gen_rhs3(op) == 0 {
                    gen_op(op);
                }
                t0_nc = 0;
                t0_ub_fin(op, lu, r3_u, 0);
            } else if sk == 0 && t0_rhs_el(lv) {
                let ru = t0_gen_rhs_el();
                t0_nc = t0_pvop(op) && t0_pv(ot);
                gen_op(op);
                t0_nc = 0;
                t0_ub_fin(op, lu, ru, 0);
            } else if sk == 1 && op == P_PCT && t0_sr_n == 1 && t0_div_test(r_sym, min) {
                // x % d == 0 or != 0: tp is past the 0
            } else if sk != 0 {
                let v = r_sym;
                t0_nc = t0_pvop(op) && t0_pv(ot);
                t0_gen_op_simple(op, sk, v, lu);
                t0_nc = 0;
                t0_adv_sr();
                if sk == 1 {
                    t0_ub_fin(op, lu, v, 1);
                } else {
                    t0_ub_fin(op, lu, t0_bm_get(v), 0);
                }
            } else {
                // A left operand that is an imm32 just loaded (a number or
                // const, no effects) is dropped and comes back after the
                // right operand: no push and pop.
                let al = asm_len;
                let kl = 0;
                if t0_im_end != 0 && t0_im_end == al && asm_bound_at != al + 1 && al >= 5 && asm_code[al - 5] == 0xb8 && t0_im_v < 0x80000000 {
                    kl = t0_im_v + 1;
                    t0_rewind(al - 5);
                    t0_im_end = 0;
                    t0_ub_end = 0;
                } else {
                    asm_push_rax();
                }
                gen_value(gen_expr(dep - 1, lv + 1));
                let ru = t0_ub_get();
                // rax = left, rcx = right; an op whose operands commute
                // (a comparison swapped) takes them the other way round:
                // pop rcx, one instruction for mov rcx, rax; pop rax
                let op2 = t0_op_comm(op);
                t0_nc = t0_pvop(op) && t0_pv(ot);
                if kl != 0 && op2 != 0 {
                    // rax = right op2 K (op K, imm32 or rcx)
                    t0_gen_op_simple(op2, 1, kl - 1, ru);
                } else if kl != 0 {
                    // mov rcx, rax; mov eax, K
                    asm_mov_rcx_rax();
                    asm_byte(0xb8);
                    asm_u32(kl - 1);
                    gen_op(op);
                } else {
                    if op2 != 0 {
                        asm_pop_rcx();
                    } else {
                        asm_bin_operands();
                        op2 = op;
                    }
                    gen_op(op2);
                }
                t0_nc = 0;
                t0_ub_fin(op, lu, ru, 0);
            }
        }
        k = K_VAL;
        steps = steps + 1;
    }
    if bm0 != T0_NOB {
        bm_n = bm0;
    }
    return k;
}

// "!" unary, a number, ( expr ), a call or a name, then postfix [i] and .f.
@rec(T0_DEPTH256) fn gen_unary(dep: u64) -> u64 {
    if dep == 0 {
        t0_fail(48);
    }
    t0_deep();
    if eat_p(P_BANG) {
        gen_value(gen_unary(dep - 1));
        asm_not();
        return K_VAL;
    }
    let k = K_VAL;
    let p = tp;
    if p >= MAX_TOK {
        fail_at(1, 0);
    }
    if tok_kind[p] == TK_NUM {
        t0_imm(tok_val[p]);
        tp = p + 1;
    } else if eat_p(P_LP) {
        k = gen_expr(dep - 1, 1);
        want_p(P_RP);
    } else {
        let n = p_ident();
        if eat_p(P_LP) {
            gen_call(dep - 1, n);
            if n == S_LOAD8 {
                t0_ub_set(255);
            } else if n == S_LOAD32 {
                t0_ub_set(4294967295);
            }
        } else {
            k = T0_K_NAME;
            r_sym = n;
        }
    }
    let steps = 0;
    while steps < MAX_TOK fuel MAX_TOK {
        if eat_p(P_LS) {
            // A global's address is left to t0_index.
            let gb = 0;
            let t = 0;
            if k == T0_K_NAME {
                let s = r_sym;
                if s >= SYM_CAP {
                    fail_at(1, 0);
                }
                if gv_def[s] == 0 {
                    t0_fail(30);
                }
                t = gv_ty[s];
                let ga = gv_addr[s];
                if ga >= T0_NOB {
                    fail_at(1, 0);
                }
                gb = ga + 1;
            } else {
                t = gen_to_place(k);
            }
            if t >= MAX_TY {
                fail_at(1, 0);
            }
            if ty_kind[t] != TYK_ARR {
                t0_fail(31);
            }
            let e = ty_a[t];
            t0_index(dep - 1, gb, ty_b[t], ty_size(e));
            k = K_PLACE;
            r_ty = e;
        } else if eat_p(P_DOT) {
            let t = gen_to_place(k);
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
            // i < MAX_FD follows from i < e <= MAX_FD.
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
            if t0_ea_end != 0 && t0_ea_end == asm_len && off < 0x10000 && t0_ea_d < 0x7fff0000 {
                // Fold the field offset into the pending lea.
                t0_rewind(t0_ea_at);
                t0_lea(t0_ea_b, t0_ea_i, t0_ea_s, t0_ea_d + off);
            } else if off < 0x10000 {
                t0_lea(0, 16, 0, off);
            } else {
                asm_field(off);
            }
            k = K_PLACE;
            r_ty = fd_ty[i];
        } else {
            return k;
        }
        steps = steps + 1;
    }
    return k;
}

// A global [u8; N] named by a buffer argument (Gen::byte_buf): its type.
@total fn gen_byte_buf(buf: u64) -> u64 {
    if buf >= SYM_CAP {
        fail_at(1, 0);
    }
    if gv_def[buf] == 0 {
        t0_fail(41);
    }
    let t = gv_ty[buf];
    if t >= MAX_TY {
        fail_at(1, 0);
    }
    if ty_kind[t] != TYK_ARR {
        t0_fail(42);
    }
    let a = ty_a[t];
    if a >= MAX_TY {
        fail_at(1, 0);
    }
    if ty_kind[a] != TYK_U8 {
        t0_fail(42);
    }
    return t;
}

// A function's argument: a global array or struct (a bare name that is not
// a local or const) or an aggregate place (g.arr, a[i] of struct type)
// passes its address; anything else is a value as gen_value makes it.
@total fn gen_arg(k: u64) -> u64 {
    if k == T0_K_NAME {
        let s = r_sym;
        if s >= SYM_CAP {
            fail_at(1, 0);
        }
        if gen_local(s) == 0 && cn_def[s] == 0 && gv_def[s] != 0 {
            if ty_aggregate(gv_ty[s]) {
                asm_mov_imm(RAX, gv_addr[s]);
                return 0;
            }
        }
    } else if k == K_PLACE {
        if ty_aggregate(r_ty) {
            return 0;
        }
    }
    gen_value(k);
    return 0;
}

@total fn ty_aggregate(t: u64) -> u64 {
    if t >= MAX_TY {
        fail_at(1, 0);
    }
    let k = ty_kind[t];
    return k == TYK_ARR || k == TYK_ARRN || k == TYK_STRUCT;
}

// ---- simple intrinsic arguments ----
// A two-argument intrinsic (rax, rcx) or adc/sbb (rax, rcx, rdx) whose
// later arguments are each a lone number, const or local (or, for adc/sbb's
// carry-in, carry()) loads them straight into rcx and rdx after the first
// argument's value, instead of push / eval / pop. Such arguments have no
// effects and cannot trap, and carry() is still read after the first
// argument, so the result is unchanged; a carry-in read from carry() is
// 0 or 1 by construction, so its range check is dropped.

var sa_k: u64;
var sa_v: u64;

// The token ending the argument starting at token t: its "," or ")".
@total fn t0_arg_end(t: u64) -> u64 {
    let depth = 0;
    while t < MAX_TOK && tok_kind[t] != TK_EOF fuel MAX_TOK {
        if depth >= MAX_TOK {
            fail_at(1, 0);
        }
        if tok_kind[t] == TK_P {
            let v = tok_val[t];
            if v == P_LP || v == P_LS {
                depth = depth + 1;
            } else if v == P_RP || v == P_RS {
                if depth == 0 {
                    return t;
                }
                depth = depth - 1;
            } else if v == P_COMMA && depth == 0 {
                return t;
            }
        }
        t = t + 1;
    }
    if t >= MAX_TOK {
        fail_at(1, 0);
    }
    return t;
}

// Whether token t is a simple argument followed by end (P_COMMA or P_RP):
// sa_k 1 an immediate sa_v, 2 a local at displacement sa_v.
@total fn t0_simple_at(t: u64, end: u64) -> u64 {
    if t >= MAX_TOK - 1 {
        fail_at(1, 0);
    }
    if tok_kind[t + 1] != TK_P || tok_val[t + 1] != end {
        return 0;
    }
    if t >= MAX_TOK {
        fail_at(1, 0);
    }
    if tok_kind[t] == TK_NUM {
        sa_k = 1;
        sa_v = tok_val[t];
        return 1;
    }
    if tok_kind[t] != TK_IDENT || tok_val[t] <= S_CONTINUE {
        return 0;
    }
    let d = gen_local(tok_val[t]);
    if d != 0 {
        sa_k = 2;
        sa_v = d - 1;
        return 1;
    }
    let v = tok_val[t];
    if v >= SYM_CAP {
        fail_at(1, 0);
    }
    if cn_def[v] {
        sa_k = 1;
        sa_v = cn_val[v];
        return 1;
    }
    return 0;
}

// Whether tokens t.. are carry() then ")" (carry the intrinsic).
@total fn t0_carry_at(t: u64) -> u64 {
    if t >= MAX_TOK {
        fail_at(1, 0);
    }
    if tok_kind[t] != TK_IDENT || tok_val[t] != S_CARRY || fn_def[S_CARRY] != 0 {
        return 0;
    }
    if t >= MAX_TOK - 3 {
        fail_at(1, 0);
    }
    return tok_kind[t + 1] == TK_P && tok_val[t + 1] == P_LP && tok_kind[t + 2] == TK_P && tok_val[t + 2] == P_RP && tok_kind[t + 3] == TK_P && tok_val[t + 3] == P_RP;
}

// Register dst (1 rcx, 2 rdx) = the simple argument at token t (re-read).
@total fn t0_load_simple(t: u64, end: u64, dst: u64) -> u64 {
    t0_simple_at(t, end);
    if sa_k == 1 {
        asm_mov_imm(dst, sa_v);
        return 0;
    }
    let r = rc_use(sa_v);
    if r == 0 {
        asm_b3(0x48, 0x8b, 0x85 | (dst << 3));
        asm_u32(sa_v);
        return 0;
    }
    r = r - 1;
    asm_rex(1, dst, r);
    asm_byte(0x8b);
    asm_byte(0xc0 | (dst << 3) | (r & 7));
    return 0;
}

// When the argument at tp is a lone number (below 2^31), const or local
// followed by "," or ")": push it and move past it; else 0.
@total fn t0_push_simple() -> u64 {
    let p = tp;
    if p >= MAX_TOK - 1 {
        fail_at(1, 0);
    }
    let e = tok_val[p + 1];
    if tok_kind[p + 1] != TK_P || !(e == P_COMMA || e == P_RP) {
        return 0;
    }
    if t0_simple_at(tp, e) == 0 {
        return 0;
    }
    if sa_k == 1 {
        if sa_v >= 0x80000000 {
            return 0;
        }
        // push imm32
        asm_byte(0x68);
        asm_u32(sa_v);
    } else {
        let r = rc_use(sa_v);
        if r == 0 {
            // push qword [rbp + disp32]
            asm_b2(0xff, 0xb5);
            asm_u32(sa_v);
        } else {
            r = r - 1;
            asm_rex(0, 0, r);
            asm_byte(0x50 | (r & 7));
        }
    }
    t0_adv();
    return 1;
}

// ---- inlining ----
// A call to a small function is compiled in place: its body's tokens are
// compiled again where the call is, as a block whose returns jump to its
// end. A function is inlined (il_scan) when its body has at most IL_MAX
// tokens, counting those of the calls inlined in it, and no typed let; at
// a call site it is inlined when it comes before the function being
// compiled in the source (il_cur), or after it when it is @total, on no
// call-graph cycle and called in that function's own body (il_order):
// inside an inlined body il_cur is the
// body's function, so il_cur falls with each nested level past the first
// and inlining cannot recurse. The arguments are evaluated in order,
// each exactly once, into fresh frame slots that bind the parameters (an
// argument that is a lone local of the caller, for a parameter the body
// never assigns, binds the parameter to that local itself: nothing in the
// arguments or the body can change it). The body sees only its own locals
// (il_lb hides the caller's), the bounds it learns are dropped after it,
// and every trap is the same ud2. The call's depth guard is kept: before
// the body (after the last argument's value), depth + level > MAX_DEPTH
// traps, and a real call inside an inlined body raises the counter by the
// inline level around it, so every depth trap fires where it did.

const IL_MAX = TZ_IL_MAX;       // tl0c/target_zen4.tl
const IL_SMALL = TZ_IL_SMALL;
const IL_STK = 4096;
// Per function symbol: its expanded body tokens (0: not inlined), its
// index in fl_* + 1, the parameters its body assigns (bit k).
var il_cost: [u64; SYM_CAP];
var il_fi: [u64; SYM_CAP];
var il_asg: [u64; SYM_CAP];
// Too long to inline, but might be once its constant arguments fold its ifs.
var il_big: [u8; SYM_CAP];
var il_on: u64;
// The first local of the body being compiled, the index of the function
// whose body it is, and the inline nesting level.
var il_lb: u64;
var il_cur: u64;
var il_lvl: u64;
// The bound arguments of the calls being inlined: displacement, bound
// (T0_NOB for an alias of a caller's local), alias.
var il_sd: [u64; IL_STK];
var il_su: [u64; IL_STK];
var il_sa: [u64; IL_STK];
var il_sn: u64;
// Returns compiled as a jump (gen_stmt's and il_call's).
var t0_nret: u64;

// ---- constant arguments of inlined calls ----
// An inlined call's argument that is a lone number or const (t0_cval), for
// a u64 parameter the callee never assigns, binds the parameter as a const
// while its body compiles (cn_def / cn_val, which every name lookup reads
// right after the body's locals): its uses compile as immediates, and an
// if on it folds (t0_kfold). Only the bindings of the body being compiled
// are in force: il_call takes the caller's out around a nested body.
var il_ks: [u64; IL_STK];   // the parameter
var il_kv: [u64; IL_STK];   // its value
var il_kd: [u8; IL_STK];    // cn_def before
var il_ko: [u64; IL_STK];   // cn_val before
var il_kn: u64;
var il_kb: u64;             // the first binding of the body being compiled

// ---- dropped results ----
// A call that is a whole statement (f(...);) drops its value. t0_void is set
// for the statement's own call and taken by gen_call before its arguments
// (they keep their values); il_void holds it for the inlined body being
// compiled, whose returns then skip a value that costs nothing to drop (a
// lone number, const or local: xb_w64's return 0), and prefetch skips its
// xor eax, eax. Anything else (a call, an operator that may trap) still runs.
var t0_void: u64;
var il_void: u64;

// Whether the tokens at t are a call ending its statement: f(...);
@total fn t0_void_at(t: u64) -> u64 {
    if t >= MAX_TOK - 3 {
        return 0;
    }
    if tok_kind[t] != TK_IDENT || tok_val[t] <= S_CONTINUE || tok_kind[t + 1] != TK_P || tok_val[t + 1] != P_LP {
        return 0;
    }
    let i = t + 2;
    let depth = 0;
    while i < MAX_TOK fuel MAX_TOK {
        if i >= MAX_TOK - 1 {
            return 0;
        }
        if tok_kind[i] == TK_P {
            let v = tok_val[i];
            if v == P_LP || v == P_LS {
                if depth >= MAX_TOK {
                    return 0;
                }
                depth = depth + 1;
            } else if v == P_RP || v == P_RS {
                if depth == 0 {
                    let j = i + 1;
                    return v == P_RP && tok_kind[j] == TK_P && tok_val[j] == P_SEMI;
                }
                depth = depth - 1;
            } else if v == P_SEMI || v == P_LB || v == P_RB {
                return 0;
            }
        }
        i = i + 1;
    }
    return 0;
}

// Whether the return value at t is a lone number, const or local before
// its ";" (no code needed when the value is dropped).
@total fn t0_lone_ret(t: u64) -> u64 {
    if t >= MAX_TOK - 2 {
        return 0;
    }
    if tok_kind[t + 1] != TK_P || tok_val[t + 1] != P_SEMI {
        return 0;
    }
    if tok_kind[t] == TK_NUM {
        return 1;
    }
    if tok_kind[t] != TK_IDENT || tok_val[t] <= S_CONTINUE {
        return 0;
    }
    t0_cval(t);
    if t0_cv_ok {
        return 1;
    }
    return gen_local(tok_val[t]) != 0;
}

// Past a lone return value and its ";".
@total fn t0_skip2() -> u64 {
    let t = tp;
    if t >= MAX_TOK - 2 {
        fail_at(1, 0);
    }
    tp = t + 2;
    return 0;
}

// ---- mulhi and wmul on one mul ----
// if mulhi(a, b) != 0 { ... } with a and b each a number, const or local:
// mul sets CF exactly when the high word is not 0, so the condition is
// mov rax, a; mov rcx, b; mul rcx; jnc else. When the then block always
// leaves, no else follows and the next statement is let x = wmul(a, b);
// with the same a and b, rax already holds that low word where the let
// starts (nothing else reaches it): that wmul emits nothing.
var t0_mw_at: u64;
var t0_mw_tp: u64;

// Whether the condition at c is mulhi(a, b) != 0 then "{".
@total fn t0_mulhi_if(c: u64) -> u64 {
    if c >= MAX_TOK - 9 || fn_def[S_MULHI] != 0 {
        return 0;
    }
    if tok_kind[c] != TK_IDENT || tok_val[c] != S_MULHI || tok_kind[c + 1] != TK_P || tok_val[c + 1] != P_LP {
        return 0;
    }
    if t0_simple_at(c + 2, P_COMMA) == 0 || t0_simple_at(c + 4, P_RP) == 0 {
        return 0;
    }
    return tok_kind[c + 6] == TK_P && tok_val[c + 6] == P_NE && tok_kind[c + 7] == TK_NUM && tok_val[c + 7] == 0 && tok_kind[c + 8] == TK_P && tok_val[c + 8] == P_LB;
}

// Whether the tokens at t are let x = wmul(a, b); with the a and b of the
// mulhi at c: the token of that a, else 0.
@total fn t0_mw_next(c: u64, t: u64) -> u64 {
    if c >= MAX_TOK - 9 || t >= MAX_TOK - 10 || fn_def[S_WMUL] != 0 {
        return 0;
    }
    if tok_kind[t] != TK_IDENT || tok_val[t] != S_LET || tok_kind[t + 1] != TK_IDENT || tok_kind[t + 2] != TK_P || tok_val[t + 2] != P_EQ {
        return 0;
    }
    if tok_kind[t + 3] != TK_IDENT || tok_val[t + 3] != S_WMUL || tok_kind[t + 4] != TK_P || tok_val[t + 4] != P_LP {
        return 0;
    }
    if tok_kind[t + 5] != tok_kind[c + 2] || tok_val[t + 5] != tok_val[c + 2] || tok_kind[t + 6] != TK_P || tok_val[t + 6] != P_COMMA {
        return 0;
    }
    if tok_kind[t + 7] != tok_kind[c + 4] || tok_val[t + 7] != tok_val[c + 4] || tok_kind[t + 8] != TK_P || tok_val[t + 8] != P_RP {
        return 0;
    }
    if tok_kind[t + 9] != TK_P || tok_val[t + 9] != P_SEMI {
        return 0;
    }
    return t + 5;
}

// After a dropped body: rax holds nothing the markers say.
@total fn t0_void_clear() -> u64 {
    t0_cc_end = 0;
    t0_ub_end = 0;
    t0_ea_end = 0;
    t0_im_end = 0;
    t0_st_end = 0;
    t0_sv_end = 0;
    return 0;
}

// Takes bindings [a, b) out of force, the latest first.
@total fn il_kundo(a: u64, b: u64) -> u64 {
    if b > IL_STK {
        fail_at(1, 0);
    }
    let i = b;
    while i > a && i <= IL_STK fuel IL_STK {
        i = i - 1;
        let s = il_ks[i];
        if s >= SYM_CAP {
            fail_at(1, 0);
        }
        cn_def[s] = il_kd[i];
        cn_val[s] = il_ko[i];
    }
    return 0;
}

// Puts bindings [a, b) in force.
@total fn il_kdo(a: u64, b: u64) -> u64 {
    if b > IL_STK {
        fail_at(1, 0);
    }
    let i = a;
    while i < b fuel IL_STK {
        let s = il_ks[i];
        if s >= SYM_CAP {
            fail_at(1, 0);
        }
        cn_def[s] = 1;
        cn_val[s] = il_kv[i];
        i = i + 1;
    }
    return 0;
}

// Whether s is a parameter bound in the body being compiled.
@total fn il_kbound(s: u64) -> u64 {
    let i = il_kb;
    while i < il_kn && i < IL_STK fuel IL_STK {
        if il_ks[i] == s {
            return 1;
        }
        i = i + 1;
    }
    return 0;
}

// Whether parameter k of function i (fl index) is declared u64.
@total fn il_pu64(i: u64, k: u64) -> u64 {
    let t = il_ptok(i, k);
    if t >= MAX_TOK - 3 {
        return 0;
    }
    return tok_kind[t] == TK_IDENT && tok_kind[t + 1] == TK_P && tok_val[t + 1] == P_COLON && tok_kind[t + 2] == TK_IDENT && tok_val[t + 2] == S_U64 && tok_kind[t + 3] == TK_P;
}

// The token of parameter k of function i (fl index).
@total fn il_ptok(i: u64, k: u64) -> u64 {
    if i >= MAX_FN {
        fail_at(1, 0);
    }
    let t0 = fl_tok[i];
    if t0 >= MAX_TOK {
        fail_at(1, 0);
    }
    let t = t0 + 1;
    let j = 0;
    let depth = 0;
    while j < k && t < MAX_TOK fuel MAX_TOK {
        if depth >= MAX_TOK {
            fail_at(1, 0);
        }
        if tok_kind[t] == TK_P {
            let v = tok_val[t];
            if v == P_LS {
                depth = depth + 1;
            } else if v == P_RS {
                if depth == 0 {
                    fail_at(1, 0);
                }
                depth = depth - 1;
            } else if v == P_COMMA && depth == 0 {
                j = j + 1;
            } else if v == P_RP && depth == 0 {
                return t;
            }
        }
        t = t + 1;
    }
    return t;
}

// The parameters of function i (fl index) named v, as bits.
@total fn il_pmask(i: u64, v: u64) -> u64 {
    let m = 0;
    let k = 0;
    if i >= MAX_FN {
        fail_at(1, 0);
    }
    let s = fl_sym[i];
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    let np = fn_np[s];
    while k < np && k < 64 fuel 64 {
        let t = il_ptok(i, k);
        if t >= MAX_TOK {
            fail_at(1, 0);
        }
        if tok_kind[t] == TK_IDENT && tok_val[t] == v {
            m = m | (1 << k);
        }
        k = k + 1;
    }
    return m;
}

// Which functions are inlined (before pass 2 compiles any).
@total fn il_scan() -> u64 {
    il_on = ASM_DEPTH_ADDR < 0x80000000 && ASM_MAX_DEPTH < 0x80000000 && ASM_MAX_DEPTH > 1024;
    let i = 0;
    while i < n_fl fuel MAX_FN {
        let s = fl_sym[i];
        if s >= SYM_CAP {
            fail_at(1, 0);
        }
        il_fi[s] = i + 1;
        il_cost[s] = 0;
        il_asg[s] = 0;
        il_big[s] = 0;
        let b = t0_find_lb(fl_tok[i]);
        let e = t0_block_end(b);
        if e > MAX_TOK || b >= MAX_TOK {
            fail_at(1, 0);
        }
        // e > b + 1, and the body's e - b - 2 tokens at most IL_MAX.
        let b2 = b + 2;
        let ok = 0;
        let cost = 0;
        if il_on && e >= b2 {
            let w = e - b2;
            ok = w <= IL_MAX && fn_np[s] <= 64;
            if ok {
                cost = w;
            }
        }
        let t = b + 1;
        // big: only the length stopped it (the assignments are still read)
        let big = il_on && e >= b2 && fn_np[s] <= 64 && !ok;
        while (ok || big) && t + 1 < e && t < T0_TOK2 fuel MAX_TOK {
            if tok_kind[t] == TK_IDENT && tok_val[t] > S_CONTINUE && tok_kind[t + 1] == TK_P {
                let v = tok_val[t];
                if v >= SYM_CAP {
                    fail_at(1, 0);
                }
                let nv = tok_val[t + 1];
                if nv == P_LP && ok && fn_def[v] && il_cost[v] != 0 && il_fi[v] <= i {
                    let ic = il_cost[v];
                    // cost > IL_MAX clears ok and ends the scan.
                    if ic > IL_MAX || cost > IL_MAX {
                        fail_at(1, 0);
                    }
                    cost = cost + ic;
                    if cost > IL_MAX {
                        ok = 0;
                        big = 1;
                    }
                } else if nv == P_EQ {
                    if s >= SYM_CAP {
                        fail_at(1, 0);
                    }
                    il_asg[s] = il_asg[s] | il_pmask(i, v);
                }
            }
            if tok_kind[t] == TK_IDENT && tok_val[t] == S_LET && tok_kind[t + 2] == TK_P && tok_val[t + 2] == P_COLON {
                ok = 0;
                big = 0;
            }
            t = t + 1;
        }
        if ok {
            il_cost[s] = cost;
        } else if big {
            il_big[s] = 1;
        }
        i = i + 1;
    }
    return 0;
}

// Whether the call of n (after its "(") is compiled in place.
@total fn il_can(n: u64) -> u64 {
    let sn = il_sn;
    if n >= SYM_CAP || sn > IL_STK {
        fail_at(1, 0);
    }
    let np = fn_np[n];
    if np > IL_STK {
        return 0;
    }
    // a memoised function or a generation's ender (tl0c/gens.tl) is called
    return il_on && fn_def[n] && il_cost[n] != 0 && (il_cost[n] <= IL_SMALL || n_loops != 0) && il_order(n) && sn + np <= IL_STK && gn_noinline(n) == 0;
}

// Whether n's place in the source lets the function being compiled inline
// it: n comes before it (il_cur), or n comes after it and this is a call
// in the function's own body (not in an inlined one), and n is @total
// (not @trusted), on no cycle of the call graph and has no @insns, @cost
// or @event (tl0c/cost.tl bounds its calls by those). Inside an inlined
// body il_cur is that body's function, and only functions before it are
// inlined there, so il_cur falls with every level past the first and
// inlining cannot recurse.
@total fn il_order(n: u64) -> u64 {
    if n >= SYM_CAP {
        fail_at(1, 0);
    }
    let f1 = il_fi[n];
    if f1 == 0 || f1 > SF_FN {
        return 0;
    }
    if f1 <= il_cur {
        return 1;
    }
    // later: a @total function on no cycle of the call graph (sf_cyc),
    // with no @insns, @cost or @event of its own (its calls keep those)
    if ic_bud[n] != 0 || ic_cst[n] != 0 || ic_evf[n] != 0 {
        return 0;
    }
    return il_lvl == 0 && f1 > il_cur + 1 && (sf_attr[n] & (SF_A_TOTAL | SF_A_TRUSTED)) == SF_A_TOTAL && sf_fi[n] == f1 && sf_cyc[f1 - 1] == 0;
}

// The inlined call's depth guard at level lv: depth + lv > MAX_DEPTH traps
// (cmp qword [addr], MAX_DEPTH - lv + 1; jae trap).
@total fn il_guard(lv: u64) -> u64 {
    if t0_df {
        return 0;
    }
    if lv > ASM_MAX_DEPTH {
        fail_at(1, 0);
    }
    if lv > t0_ilx {
        t0_ilx = lv;
    }
    if t0_ilh {
        return 0;
    }
    asm_b3(0x49, 0x81, 0xfa);   // cmp r10, MAX - lv + 1
    asm_u32(ASM_MAX_DEPTH - lv + 1);
    asm_jcc(CC_AE, t0_g_trap);
    return 0;
}

// add (ext 0) or sub (ext 5) qword [depth], lv.
@total fn il_bump(ext: u64, lv: u64) -> u64 {
    if t0_df {
        return 0;
    }
    asm_b3(0x49, 0x83, 0xc2 | (ext << 3));   // add / sub r10, lv
    asm_byte(lv);
    return 0;
}

// The call of function n after its "(", compiled in place; rax = its result.
// An inlined body that starts with an accessor guard ("if A > B ||
// B - A < K { .. }" or "if A > B || K > B - A { .. }", tl0c/safety.tl
// sf_gd_fn) the checker proved false at this call on every real walk
// (sf_gd_call: A + K <= B from the
// arguments' intervals or a relation, sf_pvs 4 at the call's name token
// nt): the body is compiled from after the guard's "}", without its test
// or its block. tp is just after the body's "{".
fn t0_gd_skip(nt: u64, n: u64, fi: u64) -> u64 {
    if nt >= MAX_TOK || fi >= SF_FN || tok_kind[nt] != TK_IDENT || tok_val[nt] != n || sf_pvs[nt] != 4 {
        return 0;
    }
    let bs = sf_bs[fi];
    if bs >= MAX_TOK || sf_gd_fn(fi) == 0 || tp != bs + 1 || sf_gdz <= tp {
        return 0;
    }
    tp = sf_gdz;
    return 1;
}

@rec(T0_DEPTH256) fn il_call(dep: u64, n: u64) -> u64 {
    if dep == 0 {
        t0_fail(48);
    }
    if n >= SYM_CAP {
        fail_at(1, 0);
    }
    // the first argument's token, for @insns (tl0c/cost.tl ic_evt)
    let at = tp;
    // il_can saw il_cost[n] != 0, which il_scan sets only with il_fi[n].
    let fi1 = il_fi[n];
    if fi1 == 0 {
        fail_at(1, 0);
    }
    let fi = fi1 - 1;
    let vd = t0_void;
    t0_void = 0;
    let np = fn_np[n];
    // the call (the token after its "("), whose proofs safety.tl recorded
    let at = tp;
    // il_scan inlines only functions of at most 64 parameters.
    if np > 64 {
        fail_at(1, 0);
    }
    let s0 = n_slots;
    let st = il_sn;
    if st > IL_STK {
        fail_at(1, 0);
    }
    // the call's name, before its "(" (sf_gd_call's token)
    let nt = SF_NONE;
    if tp >= 2 {
        nt = tp - 2;
    }
    let na = 0;
    let guarded = 0;
    let steps = 0;
    while steps < MAX_TOK && eat_p(P_RP) == 0 fuel MAX_TOK {
        let alias = 0;
        let p = tp;
        // na counts the iterations; il_can left room for np slots.
        if p >= T0_TOK1 || na >= MAX_TOK {
            fail_at(1, 0);
        }
        let e = tok_val[p + 1];
        // a ghost parameter's argument is erased and binds nothing
        // (tl0c/modes.tl)
        if na < np && md_ghost_arg(n, na) {
            tp = md_arg_skip(p);
            let sn = il_sn;
            if sn >= IL_STK {
                fail_at(1, 0);
            }
            il_sd[sn] = 0;
            il_su[sn] = T0_NOB;
            il_sa[sn] = 3;
            il_sn = sn + 1;
            alias = 2;
        }
        if alias == 0 && na < np && tok_kind[p + 1] == TK_P && (e == P_COMMA || e == P_RP) && ((il_asg[n] >> na) & 1) == 0 && il_pu64(fi, na) {
            // a lone number or const: the parameter is bound to it
            let v = t0_cval(p);
            if t0_cv_ok {
                let sn = il_sn;
                if sn >= IL_STK {
                    fail_at(1, 0);
                }
                il_sd[sn] = v;
                il_su[sn] = T0_NOB;
                il_sa[sn] = 2;
                il_sn = sn + 1;
                t0_adv();
                alias = 1;
            }
        }
        if alias == 0 && na < np && tok_kind[p] == TK_IDENT && tok_val[p] > S_CONTINUE && tok_kind[p + 1] == TK_P && (e == P_COMMA || e == P_RP) && ((il_asg[n] >> na) & 1) == 0 {
            let d = gen_local(tok_val[p]);
            if d != 0 {
                let sn = il_sn;
                if sn >= IL_STK {
                    fail_at(1, 0);
                }
                il_sd[sn] = d - 1;
                il_su[sn] = T0_NOB;
                il_sa[sn] = 1;
                il_sn = sn + 1;
                t0_adv();
                alias = 1;
            }
        }
        if alias == 0 {
            gen_arg(gen_expr(dep - 1, 1));
            let u = t0_ub_get();
            if na + 1 == np && tk_is_p(P_RP) {
                // The guard after the last argument's value, before its
                // store (unobservable), so the body's first load of it can
                // be dropped.
                let lv = il_lvl;
                if lv >= ASM_MAX_DEPTH {
                    fail_at(1, 0);
                }
                il_guard(lv + 1);
                guarded = 1;
            }
            let d = gen_slot();
            t0_loc_store(d);
            if na < np {
                let sn = il_sn;
                if sn >= IL_STK {
                    fail_at(1, 0);
                }
                il_sd[sn] = d;
                il_su[sn] = u;
                il_sa[sn] = 0;
                il_sn = sn + 1;
            }
        }
        na = na + 1;
        if eat_p(P_COMMA) == 0 {
            want_p(P_RP);
            break;
        }
        steps = steps + 1;
    }
    if na != np {
        t0_fail(44);
    }
    let lv = il_lvl;
    if lv >= ASM_MAX_DEPTH {
        fail_at(1, 0);
    }
    if guarded == 0 {
        il_guard(lv + 1);
    }
    let tp0 = tp;
    let nl = n_loc;
    let lb = il_lb;
    let ret = g_ret;
    let stp = t0_stmt_tp;
    let bm = bm_n;
    let cur = il_cur;
    let ex = t0_exit;
    let r0 = t0_nret;
    let vd0 = il_void;
    il_lvl = lv + 1;
    il_lb = n_loc;
    // the caller's bindings out of force, this body's in
    let kb0 = il_kb;
    let kn0 = il_kn;
    il_kundo(kb0, kn0);
    il_kb = kn0;
    let k = 0;
    if np > 64 {
        fail_at(1, 0);
    }
    while k < np fuel 64 {
        let j = st + k;
        if j >= IL_STK {
            fail_at(1, 0);
        }
        let pt = il_ptok(fi, k);
        if pt >= MAX_TOK {
            fail_at(1, 0);
        }
        if il_sa[j] == 2 {
            let kn = il_kn;
            let ps = tok_val[pt];
            if kn >= IL_STK || ps >= SYM_CAP {
                fail_at(1, 0);
            }
            il_ks[kn] = ps;
            il_kv[kn] = il_sd[j];
            il_kd[kn] = cn_def[ps];
            il_ko[kn] = cn_val[ps];
            il_kn = kn + 1;
        } else if il_sa[j] != 3 {
            // (3: a ghost parameter, erased: tl0c/modes.tl)
            gen_push_local(tok_val[pt], il_sd[j]);
            if il_sa[j] == 0 {
                // a refined parameter (tl0c/modes.tl) keeps its type's bound
                let rh = md_ty_hi1(n, k);
                if rh != 0 {
                    t0_bm_set(il_sd[j], t0_min(il_su[j], rh - 1));
                } else {
                    t0_bm_set(il_sd[j], il_su[j]);
                }
            }
        }
        k = k + 1;
    }
    il_kdo(kn0, il_kn);
    il_sn = st;
    il_cur = fi;
    ic_evt(IC_INL, n, at);
    t0_pre_entry(dep - 1, fi, at);
    tp = t0_find_lb(fl_tok[fi]);
    want_p(P_LB);
    g_ret = asm_label();
    il_void = vd;
    t0_gd_skip(nt, n, fi);
    // A return that ends the body falls through to its end.
    let fell = 1;
    let steps = 0;
    while steps < MAX_TOK && eat_p(P_RB) == 0 fuel MAX_TOK {
        fell = 1;
        if tk_is_kw(S_RETURN) {
            t0_stmt_tp = tp;
            t0_adv();
            // a statement of its own (rc_stmt_open): its ranges end here,
            // not at the end of the statement the call is in
            let rsc = rc_stmt_open();
            if eat_p(P_SEMI) {
                if vd == 0 {
                    asm_mov_imm(RAX, 0);
                }
            } else if vd != 0 && t0_lone_ret(tp) {
                t0_skip2();
            } else {
                if vd != 0 {
                    t0_void = t0_void_at(tp);
                }
                gen_value(gen_expr(dep - 1, 1));
                t0_void = 0;
                want_p(P_SEMI);
            }
            rc_stmt_close(rsc);
            fell = 0;
            if tk_is_p(P_RB) == 0 {
                asm_jmp(g_ret);
                ic_ev(IC_RET, 0);
                let ic1 = t0_nret;
                if ic1 >= T0_U64_MAX {
                    fail_at(1, 0);
                }
                t0_nret = ic1 + 1;
            }
        } else {
            gen_stmt(dep - 1);
            if t0_dead {
                // a folded if left by return: the rest never runs
                t0_dead = 0;
                tp = t0_skip_rest(tp);
                fell = 0;
            }
        }
        steps = steps + 1;
    }
    if fell && vd == 0 {
        asm_mov_imm(RAX, 0);
    }
    if t0_nret != r0 {
        // a jmp to the end right before it goes
        let al = asm_len;
        let nf = asm_n_fixups;
        if fell == 0 && al >= 5 && nf > 0 && asm_bound_at != al + 1 && asm_code[al - 5] == 0xe9 && asm_fix_at[nf - 1] == al - 4 && asm_fix_label[nf - 1] == g_ret {
            t0_rewind(al - 5);
            asm_n_fixups = nf - 1;
        }
        // Other paths join here: what rax was known to be no longer holds.
        asm_bind(g_ret);
        t0_cc_end = 0;
        t0_ub_end = 0;
        t0_ea_end = 0;
    }
    // The inlined body's last bytes may be a vcopy's or vzero's xor eax,
    // eax (return vcopy(...);): it stays, since the event below marks
    // where the body ends and a caller's statement must not cut below it.
    t0_vz_end = 0;
    ic_ev(IC_LNI, n);
    if vd != 0 {
        t0_void_clear();
    }
    il_void = vd0;
    t0_nret = r0;
    il_kundo(kn0, il_kn);
    il_kn = kn0;
    il_kb = kb0;
    il_kdo(kb0, kn0);
    tp = tp0;
    n_loc = nl;
    il_lb = lb;
    g_ret = ret;
    t0_stmt_tp = stp;
    bm_n = bm;
    il_cur = cur;
    t0_exit = ex;
    n_slots = s0;
    il_lvl = lv;
    return 0;
}

// A call after "(": an intrinsic or a function; rax = its result.
// ---- register arguments ----
// A function of 1 to T0_RA_MAX parameters takes its arguments in
// registers: the last in rax, the one before it in rcx, then rdx
// (t0_ra_reg). The caller evaluates them in order as before, pushing each
// but the last (a later one may be a call), then pops them into their
// registers and loads the simple ones (a lone number, const or local: no
// effects, no trap, and calls cannot change a caller's local) straight
// into theirs; nothing is left to pop after the call. The callee moves each
// into the register the allocator gave the parameter, or else into a frame
// slot after the saved registers; pass 1 counts a parameter's uses under
// its stack displacement as before. No local lives in rax, rcx or rdx, and
// the prologue (depth guard, saves) touches none of them.
const T0_RA_MAX = 3;
@total fn t0_ra(np: u64) -> u64 {
    return np >= 1 && np <= T0_RA_MAX;
}

// mov r, a (r64, r64).
@total fn t0_mov_rr(r: u64, a: u64) -> u64 {
    asm_rex(1, a, r);
    asm_byte(0x89);
    asm_byte(0xc0 | ((a & 7) << 3) | (r & 7));
    return 0;
}

// Register r = the simple argument whose end token is e.
@total fn t0_ra_simple(e: u64, r: u64) -> u64 {
    if e == 0 || e >= MAX_TOK {
        fail_at(1, 0);
    }
    t0_load_simple(e - 1, tok_val[e], r);
    return 0;
}

// A call of function n (1 to T0_RA_MAX parameters) after its "(": the
// argument k of np goes in register np - 1 - k (0 rax, 1 rcx, 2 rdx).
@rec(T0_DEPTH256) fn t0_call_ra(dep: u64, n: u64) -> u64 {
    if dep == 0 {
        t0_fail(48);
    }
    if n >= SYM_CAP {
        fail_at(1, 0);
    }
    let np = md_np(n);
    if np == 0 || np > T0_RA_MAX {
        fail_at(1, 0);
    }
    let at = tp;
    // A simple argument k's token + 1 (loaded after the others), else 0.
    let s0 = 0;
    let s1 = 0;
    let s2 = 0;
    let na = 0;
    let src = 0;
    while src < MAX_TOK && eat_p(P_RP) == 0 fuel MAX_TOK {
        let p = tp;
        if p >= MAX_TOK - 1 {
            fail_at(1, 0);
        }
        let e = tok_val[p + 1];
        let simple = 0;
        // a ghost parameter's argument is erased (tl0c/modes.tl)
        let gh = md_ghost_arg(n, src);
        if gh == 0 && na < np && tok_kind[p + 1] == TK_P && (e == P_COMMA || e == P_RP) {
            simple = t0_simple_at(p, e);
        }
        if gh {
            tp = md_arg_skip(p);
        } else if simple {
            if na == 0 {
                s0 = p + 1;
            } else if na == 1 {
                s1 = p + 1;
            } else {
                s2 = p + 1;
            }
            t0_adv();
        } else {
            gen_arg(gen_expr(dep - 1, 1));
            if na + 1 < np {
                asm_push_rax();
            }
        }
        if gh == 0 {
            if na >= MAX_TOK {
                fail_at(1, 0);
            }
            na = na + 1;
        }
        src = src + 1;
        if eat_p(P_COMMA) == 0 {
            want_p(P_RP);
            break;
        }
    }
    if na != np {
        t0_fail(44);
    }
    // Pop the pushed arguments, the latest first (argument np - 2 into
    // rcx, np - 3 into rdx), then load the simple ones.
    if np == 3 {
        if s1 == 0 {
            asm_byte(0x59);
        }
        if s0 == 0 {
            asm_byte(0x5a);
        }
    } else if np == 2 && s0 == 0 {
        asm_byte(0x59);
    }
    if s0 != 0 {
        t0_ra_simple(s0, np - 1);
    }
    if s1 != 0 && np >= 2 {
        t0_ra_simple(s1, np - 2);
    }
    if s2 != 0 && np >= 3 {
        t0_ra_simple(s2, np - 3);
    }
    if il_lvl != 0 {
        il_bump(0, il_lvl);
    }
    t0_ncall = 1;
    let nr = rc_noret(n);
    if nr == 0 {
        rc_cp_note(1, rc_t, rc_t);
        rc_wrap(1, rc_t);
    }
    asm_call(fn_label[n]);
    ic_evt(IC_CALL, n, at);
    if nr == 0 {
        rc_wrap(0, rc_t);
    }
    if il_lvl != 0 {
        il_bump(5, il_lvl);
    }
    return 0;
}

// ---- inlining a long function whose constant arguments fold it ----
// A call of an il_big function with constant arguments is inlined when
// what its body compiles to with them bound (t0_kfold on its top-level
// ifs; nothing after an if whose taken block ends in return) is no longer
// than an inlined function may be.
const IL_KLVL = 4;

// The tokens of [a, b) plus the inlined lengths of the calls among them.
@total fn il_krange(a: u64, b: u64, fi: u64) -> u64 {
    let c = 0;
    let t = a;
    if b >= MAX_TOK {
        fail_at(1, 0);
    }
    while t < b fuel MAX_TOK {
        if c > IL_MAX * 4 {
            return c;
        }
        c = c + 1;
        if tok_kind[t] == TK_IDENT && tok_val[t] > S_CONTINUE && tok_kind[t + 1] == TK_P && tok_val[t + 1] == P_LP {
            let v = tok_val[t];
            if v >= SYM_CAP {
                fail_at(1, 0);
            }
            if fn_def[v] && il_fi[v] <= fi {
                let ic = il_cost[v];
                if ic > IL_MAX {
                    fail_at(1, 0);
                }
                c = c + ic;
            }
        }
        t = t + 1;
    }
    return c;
}

// The end of the statement at t (one past its ; or its last block, after
// any else chain).
@total fn il_kstmt(t: u64) -> u64 {
    let i = t;
    let depth = 0;
    while i < MAX_TOK && tok_kind[i] != TK_EOF fuel MAX_TOK {
        if tok_kind[i] == TK_P && i + 1 < MAX_TOK {
            let v = tok_val[i];
            if v == P_LP || v == P_LS || v == P_LB {
                if depth >= MAX_TOK {
                    fail_at(1, 0);
                }
                depth = depth + 1;
            } else if (v == P_RP || v == P_RS) && depth > 0 {
                depth = depth - 1;
            } else if v == P_RB && depth > 0 {
                depth = depth - 1;
                if depth == 0 && !(tok_kind[i + 1] == TK_IDENT && tok_val[i + 1] == S_ELSE) {
                    return i + 1;
                }
            } else if depth == 0 && v == P_SEMI {
                return i + 1;
            }
        }
        i = i + 1;
    }
    return i;
}

// cost + r, or IL_MAX + 1 past IL_MAX.
@total fn il_kadd(cost: u64, r: u64) -> u64 {
    if cost > IL_MAX || r > IL_MAX {
        return IL_MAX + 1;
    }
    return cost + r;
}

// The folded length of the body block at b of function fi (with its
// constant parameters bound), or IL_MAX + 1 when longer than IL_MAX.
@total fn il_kbody(b: u64, fi: u64) -> u64 {
    let e = t0_block_end(b);
    if e == 0 || e >= MAX_TOK {
        fail_at(1, 0);
    }
    let end = e - 1;
    let cost = 0;
    let t = b + 1;
    let ns = 0;
    while t < end && cost <= IL_MAX && ns < 4096 fuel 4096 {
        ns = ns + 1;
        if tok_kind[t] == TK_IDENT && tok_val[t] == S_IF {
            let c = t + 1;
            let done = 0;
            let steps = 0;
            // an if and its else ifs, as far as they fold
            while done == 0 && steps < 64 fuel 64 {
                steps = steps + 1;
                let kf = t0_kfold(c);
                if kf == 0 || kf == 3 {
                    let se = il_kstmt(t);
                    cost = il_kadd(cost, il_krange(t, se, fi));
                    t = se;
                    done = 1;
                } else {
                    let lb = t0_kf_lb;
                    let be = t0_kf_skip(lb);
                    if kf == 2 {
                        cost = il_kadd(cost, il_krange(lb, be, fi));
                        // its block ends in return: nothing after it runs
                        if be >= 3 && tok_kind[be - 2] == TK_P && tok_val[be - 2] == P_SEMI && il_kret(lb, be) {
                            return cost;
                        }
                        let se = il_kstmt(t);
                        t = se;
                        done = 1;
                    } else if be < MAX_TOK - 1 && tok_kind[be] == TK_IDENT && tok_val[be] == S_ELSE {
                        if tok_kind[be + 1] == TK_IDENT && tok_val[be + 1] == S_IF {
                            c = be + 2;
                        } else {
                            let ee = t0_kf_skip(be + 1);
                            cost = il_kadd(cost, il_krange(be + 1, ee, fi));
                            t = ee;
                            done = 1;
                        }
                    } else {
                        t = be;
                        done = 1;
                    }
                }
            }
        } else {
            let se = il_kstmt(t);
            if se <= t {
                fail_at(1, 0);
            }
            cost = il_kadd(cost, il_krange(t, se, fi));
            t = se;
        }
    }
    if cost > IL_MAX || t < end {
        return IL_MAX + 1;
    }
    return cost;
}

// Whether the last statement of the block [lb, be) is a return.
@total fn il_kret(lb: u64, be: u64) -> u64 {
    if be < 2 || be >= MAX_TOK {
        return 0;
    }
    let i = lb + 1;
    let last = 0;
    let ns = 0;
    while i < be - 1 && ns < 4096 fuel 4096 {
        ns = ns + 1;
        last = i;
        let se = il_kstmt(i);
        if se <= i {
            return 0;
        }
        i = se;
    }
    if last == 0 || i < be - 1 {
        return 0;
    }
    return tok_kind[last] == TK_IDENT && tok_val[last] == S_RETURN;
}

// Whether the call of n after its "(" (at tp) is inlined because its
// constant arguments fold it short enough.
@total fn il_kcan(n: u64) -> u64 {
    if n >= SYM_CAP || il_sn > IL_STK {
        fail_at(1, 0);
    }
    // too long to inline as it is: past IL_MAX (il_big), or past IL_SMALL
    // outside a loop (il_can)
    if (il_big[n] == 0 && il_cost[n] <= IL_SMALL) || il_on == 0 || fn_def[n] == 0 || il_lvl >= IL_KLVL || il_order(n) == 0 {
        return 0;
    }
    let np = fn_np[n];
    if np > 64 || il_sn + np > IL_STK || np == 0 {
        return 0;
    }
    let f1 = il_fi[n];
    if f1 == 0 {
        return 0;
    }
    let fi = f1 - 1;
    // the constant arguments, bound as il_call would bind them (the
    // caller's locals and bindings out of sight)
    let kn0 = il_kn;
    let k = 0;
    let t = tp;
    let depth = 0;
    let start = t;
    let any = 0;
    while t < MAX_TOK && tok_kind[t] != TK_EOF && k < np fuel MAX_TOK {
        if tok_kind[t] == TK_P {
            let v = tok_val[t];
            if v == P_LP || v == P_LS {
                if depth >= MAX_TOK {
                    fail_at(1, 0);
                }
                depth = depth + 1;
            } else if (v == P_RP || v == P_RS) && depth > 0 {
                depth = depth - 1;
            } else if depth == 0 && (v == P_COMMA || v == P_RP) {
                if t > start && t - start == 1 && ((il_asg[n] >> k) & 1) == 0 && il_pu64(fi, k) {
                    let cv = t0_cval(start);
                    if t0_cv_ok {
                        let kn = il_kn;
                        let pt = il_ptok(fi, k);
                        if kn >= IL_STK || pt >= MAX_TOK {
                            fail_at(1, 0);
                        }
                        let ps = tok_val[pt];
                        if ps >= SYM_CAP {
                            fail_at(1, 0);
                        }
                        il_ks[kn] = ps;
                        il_kv[kn] = cv;
                        il_kn = kn + 1;
                        any = 1;
                    }
                }
                k = k + 1;
                start = t + 1;
                if v == P_RP {
                    break;
                }
            }
        }
        t = t + 1;
    }
    if any == 0 {
        il_kn = kn0;
        return 0;
    }
    let lb = il_lb;
    il_lb = n_loc;
    let kb0 = il_kb;
    il_kundo(kb0, kn0);
    // il_kd / il_ko of the tentative bindings, then in force
    let j = kn0;
    while j < il_kn && j < IL_STK fuel IL_STK {
        let s = il_ks[j];
        if s >= SYM_CAP {
            fail_at(1, 0);
        }
        il_kd[j] = cn_def[s];
        il_ko[j] = cn_val[s];
        j = j + 1;
    }
    il_kdo(kn0, il_kn);
    let cost = il_kbody(t0_find_lb(fl_tok[fi]), fi);
    il_kundo(kn0, il_kn);
    il_kn = kn0;
    il_kdo(kb0, kn0);
    il_lb = lb;
    return cost <= IL_SMALL || (n_loops != 0 && cost <= IL_MAX);
}

// ---- the wide memory forms (lex.tl S_VCOPY..S_VEQ) ----
//
// vcopy(d, s, n), vzero(d, n), viszero(a, n) and veq(a, b, n), n a number
// or const in 16..256, touch the n bytes at each address in VEX chunks:
// W-byte ymm chunks at 0, W, 2W, ... and, when W does not divide n, one
// more ending at n (overlapping the one before it); below W bytes, 16-byte
// xmm chunks the same way. W is the machine description's TZ_WIDE_BYTES
// (tl0c/target_zen4.tl: the datapath width, 32), which the VEX.256 forms
// below encode. The checks prove the n bytes at every
// address (safety.tl sf_vop: rg_raw(arg, n), as load64's 8 bytes), so the
// chunks read and write only those bytes. vcopy reads every chunk (at most
// 8, ymm0..ymm7) before it writes any, so it is a memmove and the
// overlapping chunk writes back the bytes it read; viszero and veq OR the
// chunks (or their XOR) together and vptest the result once, a
// comparison's flags a branch takes directly (t0_vtest). An address that
// is a local's register, or a proven + C on one (t0_ad_take), is the
// chunks' base and displacement itself.

// VEX (map 0F) of vector register r (0-7), first source v (0-7), length
// l (0 xmm, 1 ymm), pp (1: 66, 2: F3) and opcode op on [b + d] (b any
// general register; d below 2^31): the two-byte prefix c5 R~ vvvv~ L pp,
// or the three-byte one (c4, B~ clear) for b in r8-r15; ModRM, rsp's and
// r12's SIB, then no displacement, disp8 or disp32 (rbp and r13 take
// disp8 0).
@total fn t0_vxm(v: u64, l: u64, pp: u64, op: u64, r: u64, b: u64, d: u64) -> u64 {
    let p = ((15 - (v & 15)) << 3) | ((l & 1) << 2) | (pp & 3);
    if b >= 8 {
        asm_b3(0xc4, 0xc1, p);
    } else {
        asm_b2(0xc5, 0x80 | p);
    }
    asm_byte(op & 255);
    let g = ((r & 7) << 3) | (b & 7);
    if d == 0 && (b & 7) != 5 {
        asm_byte(g);
    } else if d < 128 {
        asm_byte(0x40 | g);
    } else {
        asm_byte(0x80 | g);
    }
    if (b & 7) == 4 {
        asm_byte(0x24);
    }
    if d < 128 {
        if d != 0 || (b & 7) == 5 {
            asm_byte(d);
        }
    } else {
        asm_u32(d & 0x7fffffff);
    }
    return 0;
}

// The offset of chunk i of n bytes in c-byte chunks (n >= c).
@total fn t0_vo(i: u64, c: u64, n: u64) -> u64 {
    if c == 0 || c > 32 || n < c || n > 256 || i >= 8 {
        fail_at(1, 0);
    }
    if (i + 1) * c <= n {
        return i * c;
    }
    return n - c;
}

// vptest v0, v0; sete al; movzx eax, al: rax = 1 when v0 is all zero, as
// a comparison's setcc; movzx (t0_cc_end), so a branch on it right after
// jumps on ZF itself (t0_jfalse).
@total fn t0_vtest(l: u64) -> u64 {
    asm_b3(0xc4, 0xe2, 0x79 | ((l & 1) << 2));
    asm_b2(0x17, 0xc0);
    t0_vzu(l);
    asm_setcc(CC_E);
    asm_movzx_eax_al();
    t0_cc_end = asm_len;
    t0_cc = CC_E;
    return 0;
}

// asm_len after vcopy's or vzero's xor eax, eax (its value 0): an
// expression statement drops it (gen_stmt).
var t0_vz_end: u64;

// Whether the program emits a wide form: _start then checks the CPU for
// AVX2 (t0_cpu_check) before main.
var t0_vused: u64;

// vzeroupper after a ymm form when the machine description asks for it
// (TZ_VZEROUPPER: Intel cores before Sapphire Rapids pay for a dirty upper
// half in later SSE code and calls; Zen 4 does not). It leaves the flags,
// so a vptest's ZF still decides the branch after it.
@total fn t0_vzu(l: u64) -> u64 {
    if TZ_VZEROUPPER != 0 && l == 1 {
        asm_b3(0xc5, 0xf8, 0x77);
    }
    return 0;
}

// The AVX2 check _start calls (label t0_cpu_l): CPUID.1:ECX OSXSAVE and
// AVX, XCR0 x87/SSE/AVX state enabled (xgetbv), CPUID.7.0:EBX AVX2; else
// "tl: needs AVX2" on fd 2 and exit_group(1), rather than an illegal
// instruction at the first wide form. A program with no wide form gets a
// lone ret.
var t0_cpu_l: u64;
var t0_cpu_msg: [u8; 64] = "tl: this program needs AVX2; this CPU or OS does not have it\n";
@total fn t0_cpu_check() -> u64 {
    asm_bind(t0_cpu_l);
    if t0_vused == 0 {
        asm_byte(0xc3);
        return 0;
    }
    let fail = asm_label();
    asm_byte(0xb8);
    asm_u32(1);                     // mov eax, 1
    asm_b2(0x0f, 0xa2);             // cpuid
    asm_b2(0x81, 0xe1);
    asm_u32(0x18000000);            // and ecx, OSXSAVE | AVX
    asm_b2(0x81, 0xf9);
    asm_u32(0x18000000);            // cmp ecx, OSXSAVE | AVX
    asm_jcc(CC_NE, fail);
    asm_b2(0x31, 0xc9);             // xor ecx, ecx
    asm_b3(0x0f, 0x01, 0xd0);       // xgetbv
    asm_b3(0x83, 0xe0, 0x06);       // and eax, 6
    asm_b3(0x83, 0xf8, 0x06);       // cmp eax, 6
    asm_jcc(CC_NE, fail);
    asm_byte(0xb8);
    asm_u32(7);                     // mov eax, 7
    asm_b2(0x31, 0xc9);             // xor ecx, ecx
    asm_b2(0x0f, 0xa2);             // cpuid
    asm_b2(0xf7, 0xc3);
    asm_u32(0x20);                  // test ebx, AVX2
    asm_jcc(CC_E, fail);
    asm_byte(0xc3);                 // ret
    asm_bind(fail);
    let n = 0;
    while n < 64 && t0_cpu_msg[n] != 0 fuel 64 {
        n = n + 1;
    }
    asm_byte(0xbf);
    asm_u32(2);                     // mov edi, 2
    asm_b3(0x48, 0x8d, 0x35);
    asm_u32(24);                    // lea rsi, [rip + 24]: the message
    asm_byte(0xba);
    asm_u32(n);                     // mov edx, n
    asm_byte(0xb8);
    asm_u32(1);                     // mov eax, 1 (write)
    asm_b2(0x0f, 0x05);             // syscall
    asm_byte(0xbf);
    asm_u32(1);                     // mov edi, 1
    asm_byte(0xb8);
    asm_u32(231);                   // mov eax, 231 (exit_group)
    asm_b2(0x0f, 0x05);             // syscall
    let k = 0;
    while k < n && k < 64 fuel 64 {
        asm_byte(t0_cpu_msg[k]);
        k = k + 1;
    }
    return 0;
}

// A wide form's call, tp after its "(" (see above).
@rec(T0_DEPTH256) fn t0_vop(dep: u64, n: u64) -> u64 {
    if dep == 0 {
        t0_fail(48);
    }
    let two = n == S_VCOPY || n == S_VEQ;
    // the second address: simple (a number, const or local) or not
    let a1 = MAX_TOK;
    let s1 = 0;
    if two {
        let e0 = t0_arg_end(tp);
        if e0 >= MAX_TOK - 1 {
            fail_at(1, 0);
        }
        a1 = e0 + 1;
        s1 = t0_simple_at(a1, P_COMMA);
    }
    gen_value(gen_expr(dep - 1, 1));
    // the first address: base b0 (rax unless a local's register), disp o0
    let b0 = 0;
    let o0 = 0;
    if two == 0 || s1 {
        // nothing runs between here and the chunks but a load into rcx
        let dv = t0_ad_take();
        if dv != 0 {
            o0 = dv - 1;
            if t0_ad_r != 0 {
                b0 = t0_ad_r - 1;
            }
        }
    }
    want_p(P_COMMA);
    let b1 = 1;
    if two {
        if s1 {
            t0_simple_at(a1, P_COMMA);
            if sa_k == 1 {
                asm_mov_imm(RCX, sa_v);
            } else {
                let r = rc_use(sa_v);
                if r != 0 {
                    // a local's register itself
                    b1 = r - 1;
                } else {
                    // mov rcx, [rbp + disp32] (t0_load_simple)
                    asm_b3(0x48, 0x8b, 0x8d);
                    asm_u32(sa_v);
                }
            }
            tp = a1 + 1;
        } else {
            asm_push_rax();
            gen_value(gen_expr(dep - 1, 1));
            asm_bin_operands();
        }
        want_p(P_COMMA);
    }
    // n: a number or const in 16..256 (error 39 otherwise)
    if t0_simple_at(tp, P_RP) == 0 || sa_k != 1 || sa_v < 16 || sa_v > 256 {
        t0_fail(39);
    }
    let w = sa_v;
    let t2 = tp;
    if t2 >= MAX_TOK {
        fail_at(1, 0);
    }
    tp = t2 + 2;
    if o0 > 0x7fffff00 {
        fail_at(1, 0);
    }
    let c = TZ_WIDE_BYTES;
    let l = 1;
    if w < TZ_WIDE_BYTES {
        c = 16;
        l = 0;
    }
    let cnt = (w + c - 1) / c;
    if cnt > 8 || cnt == 0 {
        fail_at(1, 0);
    }
    t0_vused = 1;
    let i = 0;
    if n == S_VCOPY {
        // vmovdqu vI, [s + oI] for every chunk, then vmovdqu [d + oI], vI
        while i < cnt fuel 8 {
            t0_vxm(0, l, 2, 0x6f, i, b1, t0_vo(i, c, w));
            i = i + 1;
        }
        i = 0;
        while i < cnt fuel 8 {
            t0_vxm(0, l, 2, 0x7f, i, b0, o0 + t0_vo(i, c, w));
            i = i + 1;
        }
        t0_vzu(l);
        asm_b2(0x31, 0xc0);
        t0_vz_end = asm_len;
    } else if n == S_VZERO {
        // vpxor xmm0, xmm0, xmm0 (ymm0's upper half too); vmovdqu [d + oI], v0
        asm_b2(0xc5, 0xf9);
        asm_b2(0xef, 0xc0);
        while i < cnt fuel 8 {
            t0_vxm(0, l, 2, 0x7f, 0, b0, o0 + t0_vo(i, c, w));
            i = i + 1;
        }
        t0_vzu(l);
        asm_b2(0x31, 0xc0);
        t0_vz_end = asm_len;
    } else if n == S_VISZERO {
        // vmovdqu v0, [a]; vpor v0, v0, [a + oI] for the rest; vptest
        t0_vxm(0, l, 2, 0x6f, 0, b0, o0);
        i = 1;
        while i < cnt fuel 8 {
            t0_vxm(0, l, 1, 0xeb, 0, b0, o0 + t0_vo(i, c, w));
            i = i + 1;
        }
        t0_vtest(l);
    } else {
        // vmovdqu v0, [a]; vpxor v0, v0, [b]; for the rest vmovdqu v1,
        // [a + oI]; vpxor v1, v1, [b + oI]; vpor v0, v0, v1; vptest
        t0_vxm(0, l, 2, 0x6f, 0, b0, o0);
        t0_vxm(0, l, 1, 0xef, 0, b1, 0);
        i = 1;
        while i < cnt fuel 8 {
            let o = t0_vo(i, c, w);
            t0_vxm(0, l, 2, 0x6f, 1, b0, o0 + o);
            t0_vxm(1, l, 1, 0xef, 1, b1, o);
            // vpor v0, v0, v1
            asm_b2(0xc5, 0xfd ^ ((1 - l) << 2));
            asm_b2(0xeb, 0xc1);
            i = i + 1;
        }
        t0_vtest(l);
    }
    return 0;
}

@rec(T0_DEPTH256) fn gen_call(dep: u64, n: u64) -> u64 {
    if dep == 0 {
        t0_fail(48);
    }
    // a load through a unique span kept in its hidden local, and what may
    // write it (tl0c/modes.tl md_cse_*)
    let ck = 0;
    if md_cse_n != 0 && il_lvl == 0 {
        if n == S_LOAD64 {
            ck = md_cse_key(tp);
            if ck != 0 && md_cse_hit(ck - 1, asm_bound_at, asm_len) {
                tp = md_cse_end();
                t0_loc_load(md_cse_disp(ck - 1));
                return 0;
            }
        } else {
            md_cse_call(n, tp);
        }
    } else if md_cse_n != 0 {
        md_cse_all();
    }
    if n >= SYM_CAP {
        fail_at(1, 0);
    }
    let vd = t0_void;
    t0_void = 0;
    if n == S_WMUL && t0_mw_at != 0 && t0_mw_at == asm_len && t0_mw_tp == tp && fn_def[n] == 0 {
        // rax holds the low word already (t0_mulhi_if): past a, b)
        t0_mw_at = 0;
        let t = tp;
        if t >= MAX_TOK - 4 {
            fail_at(1, 0);
        }
        tp = t + 4;
        return 0;
    }
    if il_can(n) || il_kcan(n) {
        t0_void = vd;
        return il_call(dep - 1, n);
    }
    if n == S_VCOPY || n == S_VZERO || n == S_VISZERO || n == S_VEQ {
        return t0_vop(dep - 1, n);
    }
    // the token after the call's "(" (t0_pv_call)
    let cs0 = tp;
    let at = tp;
    // 0 a function, 1 one argument, 2 two (rax, rcx), 3 (x, buf, y, z), 4 argc,
    // 5 three pushed (mprotect, call2), 6 seven pushed (syscall6), 7 a buffer
    // (bufaddr).
    let kind = 0;
    if n == S_NOT || n == S_ARENA_RESERVE || n == S_BSWAP || n == S_PREFETCH {
        kind = 1;
    } else if n == S_MULHI || n == S_ROTL || n == S_ROTR {
        kind = 2;
    } else if n == S_ADC || n == S_SBB {
        kind = 5;
    } else if n == S_CARRY || n == S_CALLDEPTH || n == S_MFENCE || n == S_PAUSE || n == S_RDTSC || n == S_SFENCE || n == S_FENCE_SL {
        kind = 4;
    } else if n == S_EXIT || n == S_NEG || n == S_ARENA || n == S_MMAP || n == S_LOAD64 || n == S_LOAD8 || n == S_LOAD32 {
        kind = 1;
    } else if n == S_WADD || n == S_WSUB || n == S_WMUL || n == S_SAR || n == S_SLT || n == S_STORE64 || n == S_STORE8 || n == S_STORE32 || n == S_STORE64_NT {
        kind = 2;
    } else if n == S_READ || n == S_WRITE || n == S_ARGV {
        kind = 3;
    } else if n == S_ARGC {
        kind = 4;
    } else if n == S_MPROTECT || n == S_CALL2 {
        kind = 5;
    } else if n == S_SYSCALL6 {
        kind = 6;
    } else if n == S_BUFADDR {
        kind = 7;
    } else if fn_def[n] == 0 {
        t0_fail(43);
    }
    let amx = 0;
    if n == S_LOAD64 || n == S_LOAD8 || n == S_PREFETCH {
        t0_am_xok = 1;
        amx = t0_am_at(tp, P_RP);
        t0_am_xok = 0;
    }
    if amx {
        let e = t0_am_e;
        if e >= MAX_TOK - 1 {
            fail_at(1, 0);
        }
        if n == S_PREFETCH {
            // prefetcht0 [...]; xor eax, eax unless the value is dropped. A
            // dropped one writes no register: when nothing else was emitted
            // rax still holds the local a store just left in it.
            let a0 = asm_len;
            let st = t0_st_end != 0 && t0_st_end == a0 && asm_bound_at != a0 + 1;
            let sd = t0_st_d;
            t0_am_ea(dep - 1, 0, 1);
            st = st && asm_len == a0;
            t0_ea_emit(0, 0x0f, 0x18, TZ_PREFETCH_HINT, t0_am_rb, t0_am_ri, t0_am_rs, t0_am_c);
            if vd == 0 {
                asm_b2(0x31, 0xc0);
            } else {
                t0_void_clear();
                if st {
                    t0_st_end = asm_len;
                    t0_st_d = sd;
                }
            }
        } else {
            t0_am_load(dep - 1, n);
        }
        tp = e + 1;
        return 0;
    }
    if (n == S_STORE64 || n == S_STORE8) && t0_am_at(tp, P_COMMA) {
        let e = t0_am_e;
        if e >= MAX_TOK - 1 {
            fail_at(1, 0);
        }
        return t0_am_store(dep - 1, n, e + 1);
    }
    let na = 0;
    let buf = 0;
    // The intrinsics that clobber r8-r11.
    let vol = 0;
    let vt0 = rc_t;
    if kind == 3 || kind == 6 || n == S_ARENA || n == S_MMAP || ((n == S_MPROTECT || n == S_CALL2) && kind == 5) {
        vol = 1;
        t0_vol = 1;
        if n == S_CALL2 {
            vol = 2;
        }
        rc_save_vol(1, vol == 2);
    }
    // 1: rax, rcx loaded directly; 2: rax, rcx, rdx; 3: and rdx = carry();
    // 4, 5: rax, rcx and a carry-in that is the number 0, 1 (no rdx).
    let fast = 0;
    // A bound of a two-argument intrinsic's second argument (store8's
    // value: at most 255 needs no check).
    let u1 = T0_NOB;
    // store64 / store8's displacement + 1 (t0_ad_take), 0 for none
    let sdisp = 0;
    // wadd / wsub / wmul's immediate + 1, 0 for none (rcx)
    let wimm = 0;
    if kind == 2 || (kind == 5 && (n == S_ADC || n == S_SBB)) {
        let e0 = t0_arg_end(tp);
        if e0 >= MAX_TOK {
            fail_at(1, 0);
        }
        if tok_kind[e0] == TK_P && tok_val[e0] == P_COMMA && e0 > tp {
            let a1 = e0 + 1;
            if kind == 2 && (n == S_WADD || n == S_WSUB) && t0_cf_at(a1) {
                // wsub(x, a cmp b) / wadd(x, a cmp b): cmp; sbb / adc rax, 0
                gen_value(gen_expr(dep - 1, 1));
                want_p(P_COMMA);
                t0_cf_at(a1);
                t0_cf_emit();
                t0_cf_take(n == S_WSUB);
                if a1 >= MAX_TOK - 4 {
                    fail_at(1, 0);
                }
                tp = a1 + 4;
                na = 2;
                fast = 6;
            } else if kind == 2 && t0_rhs3_arg(a1) {
                // the second argument straight into rcx (t0_rhs3)
                gen_value(gen_expr(dep - 1, 1));
                want_p(P_COMMA);
                if t0_rhs3_arg(a1) == 0 {
                    fail_at(1, 0);
                }
                t0_gen_rhs3(0);
                u1 = r3_u;
                want_p(P_RP);
                na = 2;
                fast = 1;
            } else if kind == 2 && t0_simple_at(a1, P_RP) {
                gen_value(gen_expr(dep - 1, 1));
                if n == S_STORE64 || n == S_STORE8 || n == S_STORE32 || n == S_STORE64_NT {
                    sdisp = t0_ad_take();
                }
                want_p(P_COMMA);
                // wadd / wsub / wmul by a number or const below 2^31: the
                // immediate form, no rcx
                t0_simple_at(a1, P_RP);
                if sa_k == 1 && sa_v < 0x80000000 && (n == S_WADD || n == S_WSUB || n == S_WMUL) {
                    wimm = sa_v + 1;
                } else {
                    t0_load_simple(a1, P_RP, 1);
                }
                if sa_k == 1 {
                    u1 = sa_v;
                } else {
                    u1 = t0_bm_get(sa_v);
                }
                tp = a1 + 2;
                na = 2;
                fast = 1;
            } else if kind == 5 && t0_simple_at(a1, P_COMMA) {
                let a2 = a1 + 2;
                if a2 >= MAX_TOK {
                    fail_at(1, 0);
                }
                if t0_simple_at(a2, P_RP) {
                    fast = 2;
                    if sa_k == 1 && sa_v <= 1 && tok_kind[a2] == TK_NUM {
                        fast = 4 + sa_v;
                    }
                } else if t0_carry_at(a2) {
                    fast = 3;
                }
                if fast != 0 {
                    gen_value(gen_expr(dep - 1, 1));
                    want_p(P_COMMA);
                    t0_load_simple(a1, P_COMMA, 1);
                    if fast == 2 {
                        t0_load_simple(a2, P_RP, 2);
                        tp = a2 + 2;
                    } else if fast >= 4 {
                        tp = a2 + 2;
                    } else {
                        // The carry-in is r11 itself (below).
                        tp = a2 + 4;
                    }
                    na = 3;
                }
            }
        }
    }
    if kind == 0 && t0_ra(md_np(n)) {
        return t0_call_ra(dep - 1, n);
    }
    let args = 0;
    while args < MAX_TOK && fast == 0 && eat_p(P_RP) == 0 fuel MAX_TOK {
        // na counts the iterations here.
        if na >= MAX_TOK {
            fail_at(1, 0);
        }
        // A ghost parameter's argument is erased (tl0c/modes.tl).
        // A function's argument that is a lone number, const or local is
        // pushed as it is: push imm32 / push r64 / push [rbp + disp32].
        if kind == 0 && md_ghost_arg(n, args) {
            tp = md_arg_skip(tp);
            if eat_p(P_COMMA) == 0 {
                want_p(P_RP);
                break;
            }
        } else if kind == 0 && t0_push_simple() {
            na = na + 1;
            if eat_p(P_COMMA) == 0 {
                want_p(P_RP);
                break;
            }
        } else {
            let k = gen_expr(dep - 1, 1);
            if (kind == 3 && na == 1) || (kind == 7 && na == 0) {
                if k != T0_K_NAME {
                    t0_fail(40);
                }
                let bs = r_sym;
                if bs >= SYM_CAP {
                    fail_at(1, 0);
                }
                buf = bs;
            } else {
                if kind == 0 {
                    gen_arg(k);
                } else {
                    gen_value(k);
                    if kind == 2 && na == 1 {
                        u1 = t0_ub_get();
                    }
                }
                if kind == 0 || kind == 3 || kind == 5 || kind == 6 || (kind == 2 && na == 0) {
                    asm_push_rax();
                }
            }
            na = na + 1;
            if eat_p(P_COMMA) == 0 {
                want_p(P_RP);
                break;
            }
        }
        args = args + 1;
    }
    if buf >= SYM_CAP {
        fail_at(1, 0);
    }
    if kind == 1 {
        if na != 1 {
            t0_fail(39);
        }
        if n == S_EXIT {
            // mov rdi, rax; mov eax, 60; syscall
            asm_mov_rdi_rax();
            asm_mov_imm(RAX, ASM_SYS_EXIT);
            asm_syscall();
        } else if n == S_NEG {
            asm_b3(0x48, 0xf7, 0xd8);
        } else if n == S_ARENA {
            asm_call(l_arena);
        } else if n == S_MMAP {
            asm_call(l_mmap);
        } else if n == S_LOAD64 {
            let dv = t0_ad_take();
            let at = asm_len;
            if dv != 0 {
                let ab = 0;
                if t0_ad_r != 0 {
                    ab = t0_ad_r - 1;
                }
                t0_ad_emit(0, dv - 1);
                t0_lt_note(at, 1, ab, 16, 0, dv - 1);
            } else {
                asm_load_rax_mrax();
                t0_lt_note(at, 1, 0, 16, 0, 0);
            }
            if ck != 0 {
                t0_loc_store(md_cse_disp(ck - 1));
                md_cse_kept(ck - 1, asm_len);
            }
        } else if n == S_LOAD32 {
            // mov eax, [rax] (zero-extends)
            let dv = t0_ad_take();
            if dv != 0 {
                t0_ad_emit(4, dv - 1);
            } else {
                asm_b2(0x8b, 0x00);
            }
        } else if n == S_NOT {
            // not rax
            asm_b3(0x48, 0xf7, 0xd0);
        } else if n == S_BSWAP {
            // bswap rax
            asm_b3(0x48, 0x0f, 0xc8);
        } else if n == S_PREFETCH {
            // prefetcht0 [rax] (or [base + C], t0_ad_take); xor eax, eax (a
            // hint: no fault, no result; none when the result is dropped)
            let dv = t0_ad_take();
            if dv != 0 {
                let ab = 0;
                if t0_ad_r != 0 {
                    ab = t0_ad_r - 1;
                }
                t0_ad_r = 0;
                t0_ea_emit(0, 0x0f, 0x18, TZ_PREFETCH_HINT, ab, 16, 0, dv - 1);
            } else {
                asm_b3(0x0f, 0x18, TZ_PREFETCH_HINT << 3);
            }
            if vd == 0 {
                asm_b2(0x31, 0xc0);
            } else {
                t0_void_clear();
            }
        } else if n == S_ARENA_RESERVE {
            // Trap on 0 bytes or an arena already mapped; [rt_vars + 24] =
            // rax; rax = 0.
            asm_test_rax();
            asm_jcc(CC_E, t0_g_trap);
            asm_mov_imm(RCX, rt_vars);
            asm_b2(0x48, 0x83);
            asm_b2(0x39, 0x00);
            asm_jcc(CC_NE, t0_g_trap);
            asm_b2(0x48, 0x89);
            asm_b2(0x41, 0x18);
            asm_mov_imm(RAX, 0);
        } else {
            let dv = t0_ad_take();
            let at = asm_len;
            if dv != 0 {
                let ab = 0;
                if t0_ad_r != 0 {
                    ab = t0_ad_r - 1;
                }
                t0_ad_emit(1, dv - 1);
                t0_lt_note(at, 4, ab, 16, 0, dv - 1);
            } else {
                asm_movzx_eax_mrax();
                t0_lt_note(at, 4, 0, 16, 0, 0);
            }
        }
    } else if kind == 2 {
        if na != 2 {
            t0_fail(39);
        }
        if fast == 0 {
            asm_bin_operands();
        }
        if fast == 6 {
            // done above
        } else if wimm == 1 && (n == S_WADD || n == S_WSUB) {
            // wadd / wsub by 0: rax as it is
        } else if wimm != 0 && n == S_WADD {
            // add rax, imm32 (wrapping, as the trapless proven + is: a
            // load or store right after takes it as its displacement)
            asm_b2(0x48, 0x05);
            asm_u32(wimm - 1);
            t0_ad_end = asm_len;
        } else if wimm != 0 && n == S_WSUB {
            // sub rax, imm32
            asm_b2(0x48, 0x2d);
            asm_u32(wimm - 1);
        } else if wimm != 0 {
            // imul rax, rax, imm32
            asm_b3(0x48, 0x69, 0xc0);
            asm_u32(wimm - 1);
        } else if n == S_WADD {
            asm_add_rax_rcx();
        } else if n == S_WSUB {
            asm_sub_rax_rcx();
        } else if n == S_WMUL {
            asm_b2(0x48, 0x0f);
            asm_b2(0xaf, 0xc1);
        } else if n == S_SAR {
            if t0_pv_call(cs0) == 0 {
                asm_cmp_rcx_63();
                asm_jcc(ASM_CC_A, t0_g_trap);
            }
            asm_b3(0x48, 0xd3, 0xf8);
        } else if n == S_SLT {
            asm_cmp_set(12);
        } else if n == S_MULHI {
            // mul rcx; mov rax, rdx
            asm_b3(0x48, 0xf7, 0xe1);
            asm_b3(0x48, 0x89, 0xd0);
        } else if n == S_ROTL || n == S_ROTR {
            if t0_pv_call(cs0) == 0 {
                asm_cmp_rcx_63();
                asm_jcc(ASM_CC_A, t0_g_trap);
            }
            if n == S_ROTL {
                asm_b3(0x48, 0xd3, 0xc0);
            } else {
                asm_b3(0x48, 0xd3, 0xc8);
            }
        } else if n == S_STORE64_NT {
            // movnti [rax], rcx; mov rax, rcx
            if sdisp != 0 {
                t0_ad_emit(6, sdisp - 1);
            } else {
                asm_b2(0x48, 0x0f);
                asm_b2(0xc3, 0x08);
            }
            asm_b3(0x48, 0x89, 0xc8);
            t0_sv_end = asm_len;
        } else if n == S_STORE32 {
            // mov rdx, rcx; shr rdx, 32; jne trap (unless the value is
            // known to be below 2^32); mov [rax], ecx; mov rax, rcx
            if u1 > 4294967295 && t0_pv_call(cs0) == 0 {
                asm_b3(0x48, 0x89, 0xca);
                asm_b2(0x48, 0xc1);
                asm_b2(0xea, 0x20);
                asm_jcc(CC_NE, t0_g_trap);
            }
            if sdisp != 0 {
                t0_ad_emit(5, sdisp - 1);
            } else {
                asm_b2(0x89, 0x08);
            }
            asm_b3(0x48, 0x89, 0xc8);
            t0_sv_end = asm_len;
        } else if n == S_STORE64 {
            // mov [rax], rcx; mov rax, rcx (xchg rax, rcx is 3 uops)
            if sdisp != 0 {
                t0_ad_emit(2, sdisp - 1);
            } else {
                asm_b3(0x48, 0x89, 0x08);
            }
            asm_b3(0x48, 0x89, 0xc8);
            t0_sv_end = asm_len;
        } else {
            // cmp rcx, 255; ja trap (unless the value is known to be at
            // most 255); mov [rax], cl; mov rax, rcx
            if u1 > 255 && t0_pv_call(cs0) == 0 {
                asm_b3(0x48, 0x81, 0xf9);
                asm_u32(255);
                asm_jcc(ASM_CC_A, t0_g_trap);
            }
            if sdisp != 0 {
                t0_ad_emit(3, sdisp - 1);
            } else {
                asm_b2(0x88, 0x08);
            }
            asm_b3(0x48, 0x89, 0xc8);
            t0_sv_end = asm_len;
        }
    } else if kind == 3 {
        if na != 4 {
            t0_fail(39);
        }
        let t = gen_byte_buf(buf);
        if n == S_ARGV {
            asm_pop_rdx();
            asm_pop_rsi();
            asm_pop_rdi();
            asm_mov_rax_rsi();
            asm_add_rax_rdx();
            asm_jcc(CC_B, t0_g_trap);
            if t >= MAX_TY {
                fail_at(1, 0);
            }
            asm_mov_imm(RCX, ty_b[t]);
            asm_cmp_rax_rcx();
            asm_jcc(ASM_CC_A, t0_g_trap);
            asm_mov_imm(RAX, gv_addr[buf]);
            asm_add_rsi_rax();
            asm_call(l_argv);
        } else if n == S_READ {
            if t >= MAX_TY {
                fail_at(1, 0);
            }
            asm_sys_rw(ASM_SYS_READ, ty_b[t], gv_addr[buf], t0_g_trap);
        } else {
            if t >= MAX_TY {
                fail_at(1, 0);
            }
            asm_sys_rw(ASM_SYS_WRITE, ty_b[t], gv_addr[buf], t0_g_trap);
        }
    } else if kind == 5 {
        if na != 3 {
            t0_fail(39);
        }
        if n == S_ADC || n == S_SBB {
            // pop rdx (c); pop rcx (b); pop rax (a); c > 1 traps;
            // shr edx, 1 (CF = c); adc/sbb rax, rcx; setb dl; movzx edx, dl;
            // [cy_addr] = rdx.
            if fast == 0 {
                asm_pop_rdx();
                asm_pop_rcx();
                asm_pop_rax();
            }
            if fast < 3 {
                asm_b2(0x48, 0x83);
                asm_b2(0xfa, 0x01);
                asm_jcc(ASM_CC_A, t0_g_trap);
            }
            // CF = the carry-in: shr r11d, 1 (carry() itself, 0 or 1),
            // shr edx, 1, nothing for the number 0 (add/sub rax, rcx) or
            // stc for the number 1; adc/sbb rax, rcx; r11 = CF: setb r11b.
            // The carry lives in r11, which no local uses when the program
            // calls adc, sbb or carry; it starts at 0 and only ever holds 0
            // or 1 (syscalls and call2 save it), so its upper bits are 0 and
            // setb r11b alone sets all of it.
            if fast == 3 {
                asm_b3(0x41, 0xd1, 0xeb);
            } else if fast == 5 {
                asm_byte(0xf9);
            } else if fast != 4 {
                asm_b2(0xd1, 0xea);
            }
            if fast == 4 {
                if n == S_ADC {
                    asm_add_rax_rcx();
                } else {
                    asm_sub_rax_rcx();
                }
            } else if n == S_ADC {
                asm_b3(0x48, 0x11, 0xc8);
            } else {
                asm_b3(0x48, 0x19, 0xc8);
            }
            asm_b2(0x41, 0x0f);
            asm_b2(0x92, 0xc3);
        } else if n == S_MPROTECT {
            // pop rdx; pop rsi; pop rdi; mov eax, 10; syscall; a negative
            // result (js) traps.
            asm_pop_rdx();
            asm_pop_rsi();
            asm_pop_rdi();
            asm_byte(0xb8);
            asm_u32(10);
            asm_syscall();
            asm_test_rax();
            asm_jcc(8, t0_g_trap);
        } else {
            // pop rsi; pop rdi; pop rax; mov rdx, rsp; and rsp, -16;
            // push rdx; push rdx; call rax; pop rsp.
            asm_pop_rsi();
            asm_pop_rdi();
            asm_pop_rax();
            asm_b3(0x48, 0x89, 0xe2);
            asm_b2(0x48, 0x83);
            asm_b2(0xe4, 0xf0);
            asm_b3(0x52, 0x52, 0xff);
            asm_b2(0xd0, 0x5c);
        }
    } else if kind == 6 {
        if na != 7 {
            t0_fail(39);
        }
        // pop r9; pop r8; pop r10; pop rdx; pop rsi; pop rdi; pop rax; syscall
        asm_b2(0x41, 0x59);
        asm_b2(0x41, 0x58);
        asm_b2(0x41, 0x5a);
        asm_pop_rdx();
        asm_pop_rsi();
        asm_pop_rdi();
        asm_pop_rax();
        asm_syscall();
    } else if kind == 7 {
        if na != 1 {
            t0_fail(39);
        }
        gen_byte_buf(buf);
        asm_mov_imm(RAX, gv_addr[buf]);
    } else if kind == 4 {
        if na != 0 {
            t0_fail(39);
        }
        if n == S_CARRY {
            // mov rax, r11
            asm_b3(0x4c, 0x89, 0xd8);
        } else if n == S_CALLDEPTH {
            t0_ncall = 1;
            // mov rax, r10
            asm_b3(0x4c, 0x89, 0xd0);
        } else if n == S_SFENCE {
            // sfence; xor eax, eax
            asm_b3(0x0f, 0xae, 0xf8);
            asm_b2(0x31, 0xc0);
        } else if n == S_MFENCE {
            // mfence; xor eax, eax
            asm_b3(0x0f, 0xae, 0xf0);
            asm_b2(0x31, 0xc0);
        } else if n == S_FENCE_SL {
            // lock or qword [rsp], 0; xor eax, eax: a locked read-modify-
            // write of the stack's top word (its value unchanged) orders
            // every earlier load and store before every later one on
            // write-back memory, as mfence does, at a fraction of its cost
            // (no wait for the write-combining buffers: non-temporal stores
            // still take sfence first)
            asm_b3(0xf0, 0x48, 0x83);
            asm_b3(0x0c, 0x24, 0x00);
            asm_b2(0x31, 0xc0);
        } else if n == S_PAUSE {
            // pause; xor eax, eax
            asm_b2(0xf3, 0x90);
            asm_b2(0x31, 0xc0);
        } else if n == S_RDTSC {
            // lfence; rdtsc; shl rdx, 32; or rax, rdx (rdx is never a
            // local's register or a pending argument here: mulhi's rule)
            asm_b3(0x0f, 0xae, 0xe8);
            asm_b2(0x0f, 0x31);
            asm_b2(0x48, 0xc1);
            asm_b2(0xe2, 0x20);
            asm_b3(0x48, 0x09, 0xd0);
        } else {
            asm_mov_imm(RCX, t0_rt_at(16));
            asm_b3(0x48, 0x8b, 0x01);
            asm_load_rax_mrax();
        }
    } else {
        if n >= SYM_CAP {
            fail_at(1, 0);
        }
        if na != md_np(n) {
            t0_fail(44);
        }
        // Inside an inlined body the counter is short by the inline level.
        if il_lvl != 0 {
            il_bump(0, il_lvl);
        }
        t0_ncall = 1;
        let nr = rc_noret(n);
        if nr == 0 && na == 0 {
            rc_cp_note(1, rc_t, rc_t);
            rc_wrap(1, rc_t);
        } else if nr == 0 {
            rc_cp_note(2, rc_t, rc_t);
        }
        asm_call_args(fn_label[n], na);
        ic_evt(IC_CALL, n, at);
        if nr == 0 && na == 0 {
            rc_wrap(0, rc_t);
        }
        if il_lvl != 0 {
            il_bump(5, il_lvl);
        }
    }
    if vol {
        rc_save_vol(0, vol == 2);
        rc_cp_note(2, vt0, rc_t);
    }
    return 0;
}

// ---- statements ----

@rec(T0_DEPTH256) fn gen_block(dep: u64) -> u64 {
    if dep == 0 {
        t0_fail(48);
    }
    want_p(P_LB);
    let nl = n_loc;
    let ns = n_slots;
    t0_exit = 0;
    let steps = 0;
    while steps < MAX_TOK && eat_p(P_RB) == 0 fuel MAX_TOK {
        if tp >= MAX_TOK {
            fail_at(1, 0);
        }
        if tok_kind[tp] == TK_EOF {
            t0_fail(16);
        }
        let ex = tk_is_kw(S_RETURN) || tk_is_kw(S_BREAK) || tk_is_kw(S_CONTINUE);
        gen_stmt(dep - 1);
        t0_exit = ex;
        if t0_dead {
            // a folded if that always leaves: the rest never runs
            t0_dead = 0;
            t0_exit = 1;
            tp = t0_skip_rest(tp);
        }
        steps = steps + 1;
    }
    n_loc = nl;
    n_slots = ns;
    return 0;
}

// After "if": cond, block, then else block or else if.
// ---- ifs on constants ----
// An if whose condition is X op Y (a comparison of two numbers or consts,
// bound parameters included), or X op Y && ... with no || outside
// parentheses, folds: a false one compiles only its else, a true one only
// its block (with the rest of the condition, if any). When the block that
// runs always leaves, t0_dead tells the enclosing block that the rest of
// it never runs.
var t0_dead: u64;
var t0_kf_lb: u64;    // the folded if's block
var t0_kf_at: u64;    // the rest of its condition (after &&)

// 0: no fold; 1 false; 2 true; 3 true so far, the rest at t0_kf_at.
@total fn t0_kfold(c: u64) -> u64 {
    if c >= MAX_TOK - 4 {
        return 0;
    }
    if tok_kind[c + 1] != TK_P {
        return 0;
    }
    let op = tok_val[c + 1];
    if !(op == P_EQEQ || op == P_NE || op == P_LT || op == P_LE || op == P_GT || op == P_GE) {
        return 0;
    }
    let a = t0_cval(c);
    if t0_cv_ok == 0 {
        return 0;
    }
    let b = t0_cval(c + 2);
    if t0_cv_ok == 0 {
        return 0;
    }
    let r = 0;
    if op == P_EQEQ {
        r = a == b;
    } else if op == P_NE {
        r = a != b;
    } else if op == P_LT {
        r = a < b;
    } else if op == P_LE {
        r = a <= b;
    } else if op == P_GT {
        r = a > b;
    } else {
        r = a >= b;
    }
    if tok_kind[c + 3] != TK_P {
        return 0;
    }
    let nx = tok_val[c + 3];
    if nx == P_LB {
        t0_kf_lb = c + 3;
        return 1 + r;
    }
    if nx != P_ANDAND {
        return 0;
    }
    // the block: the first { outside parentheses; no || before it
    let t = c + 4;
    let depth = 0;
    while t < MAX_TOK && tok_kind[t] != TK_EOF fuel MAX_TOK {
        if tok_kind[t] == TK_P {
            let v = tok_val[t];
            if v == P_LP || v == P_LS {
                if depth >= MAX_TOK {
                    fail_at(1, 0);
                }
                depth = depth + 1;
            } else if v == P_RP || v == P_RS {
                if depth == 0 {
                    return 0;
                }
                depth = depth - 1;
            } else if depth == 0 && v == P_OROR {
                return 0;
            } else if depth == 0 && v == P_LB {
                t0_kf_lb = t;
                t0_kf_at = c + 4;
                if r {
                    return 3;
                }
                return 1;
            }
        }
        t = t + 1;
    }
    return 0;
}

// The token after the block at b.
@total fn t0_kf_skip(b: u64) -> u64 {
    if b >= MAX_TOK || tok_kind[b] != TK_P || tok_val[b] != P_LB {
        t0_fail(10);
    }
    return t0_block_end(b);
}

// The } that closes the block whose statements continue at t.
@total fn t0_skip_rest(t: u64) -> u64 {
    let i = t;
    let depth = 0;
    while i < MAX_TOK && tok_kind[i] != TK_EOF fuel MAX_TOK {
        if tok_kind[i] == TK_P {
            let v = tok_val[i];
            if v == P_LB {
                if depth >= MAX_TOK {
                    fail_at(1, 0);
                }
                depth = depth + 1;
            } else if v == P_RB {
                if depth == 0 {
                    return i;
                }
                depth = depth - 1;
            }
        }
        i = i + 1;
    }
    t0_fail(10);
    return t;
}

// A folded if (after its condition's fold, t0_kf_lb its block): only the
// branch that runs is compiled.
@rec(T0_DEPTH256) fn t0_kif(dep: u64, taken: u64) -> u64 {
    if dep == 0 {
        t0_fail(48);
    }
    let dead = 0;
    if taken {
        tp = t0_kf_lb;
        let s0 = bm_n;
        gen_block(dep - 1);
        dead = t0_exit;
        t0_bm_join(s0, s0);
        // the else chain never runs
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
            let s2 = bm_n;
            if eat_kw(S_IF) {
                let nl = n_loc;
                let ns = n_slots;
                gen_if(dep - 1);
                dead = t0_dead;
                n_loc = nl;
                n_slots = ns;
            } else {
                gen_block(dep - 1);
                dead = t0_exit;
            }
            t0_bm_join(s2, s2);
        }
    }
    t0_dead = dead;
    t0_cc_end = 0;
    t0_ub_end = 0;
    t0_ea_end = 0;
    return 0;
}

@rec(T0_DEPTH256) fn gen_if(dep: u64) -> u64 {
    if dep == 0 {
        t0_fail(48);
    }
    t0_deep();
    let kf = t0_kfold(tp);
    if kf == 1 || kf == 2 {
        return t0_kif(dep - 1, kf == 2);
    }
    if kf == 3 {
        // true && rest: the if on the rest
        tp = t0_kf_at;
    }
    let f = asm_label();
    let end = asm_label();
    let c0 = tp;
    if c0 >= MAX_TOK {
        fail_at(1, 0);
    }
    t0_stmt_tp = tp;
    let mh = kf == 0 && t0_mulhi_if(c0);
    if mh {
        // mov rax, a; mov rcx, b; mul rcx; jnc f
        t0_load_simple(c0 + 2, P_COMMA, RAX);
        t0_load_simple(c0 + 4, P_RP, RCX);
        asm_b3(0x48, 0xf7, 0xe1);
        asm_jcc(CC_AE, f);
        if c0 >= MAX_TOK - 9 {
            fail_at(1, 0);
        }
        tp = c0 + 8;
    } else {
        t0_cond(dep - 1, f);
    }
    ic_ev(IC_IF, 0);
    let c1 = tp;
    // The then block runs with the condition's bounds; what it changes
    // loses its bound after it.
    let s0 = bm_n;
    t0_cond_marks(c0, c1);
    let s1 = bm_n;
    gen_block(dep - 1);
    let ex = t0_exit;
    t0_bm_join(s0, s1);
    if ex == 0 && tk_is_kw(S_ELSE) {
        // past the else (with no else, or a then block that always
        // exits, nothing follows to jump over)
        asm_jmp(end);
    }
    asm_bind(f);
    ic_ev(IC_ARM, 0);
    // a join (with no jump before it, the then block's last code is right
    // before it): no peephole looks back past it
    t0_cc_end = 0;
    t0_ub_end = 0;
    t0_ea_end = 0;
    if mh && ex && tk_is_kw(S_ELSE) == 0 {
        let wa = t0_mw_next(c0, tp);
        if wa != 0 {
            t0_mw_at = asm_len;
            t0_mw_tp = wa;
        }
    }
    if eat_kw(S_ELSE) {
        let s2 = bm_n;
        if eat_kw(S_IF) {
            let nl = n_loc;
            let ns = n_slots;
            gen_if(dep - 1);
            // the then block may fall through
            t0_dead = 0;
            n_loc = nl;
            n_slots = ns;
        } else {
            gen_block(dep - 1);
        }
        t0_bm_join(s2, s2);
    } else if ex && c1 == c0 + 3 {
        // if x >= C { ... return; } leaves x < C after it.
        let d = t0_cmp3(c0);
        if d != 0 {
            let op = t0_cmp_op;
            if op == P_GE {
                t0_bm_lt(d, P_LT, t0_cmp_c);
            } else if op == P_GT {
                t0_bm_lt(d, P_LE, t0_cmp_c);
            }
        }
    }
    asm_bind(end);
    ic_ev(IC_FI, 0);
    t0_cc_end = 0;
    t0_ub_end = 0;
    t0_ea_end = 0;
    return 0;
}

// A counted loop needs no fuel counter: its condition is x < C or
// x < C && ..., with no || outside parentheses, x a local, C a number or
// const no larger than the fuel, the body's first statement is x = x + 1
// and nothing else in the body assigns x. x then goes up by one every
// iteration (the step runs before any continue) and the loop stops before
// x reaches C, so it runs at most C <= fuel times and its fuel never runs
// out. 1 for such a loop; j is its fuel token, tp its condition.
fn t0_counted(j: u64, fv: u64) -> u64 {
    let c = tp;
    // The EOF token ends every token list well before MAX_TOK.
    if c >= MAX_TOK - 4 || j >= MAX_TOK - 9 {
        fail_at(1, 0);
    }
    if !(tok_kind[c] == TK_IDENT && tok_kind[c + 1] == TK_P && tok_val[c + 1] == P_LT) {
        return 0;
    }
    let xs = tok_val[c];
    if xs >= SYM_CAP || gen_local(xs) == 0 {
        return 0;
    }
    let ck = tok_kind[c + 2];
    let cv = tok_val[c + 2];
    let bound = 0;
    if ck == TK_NUM {
        bound = cv;
    } else if ck == TK_IDENT && cv > S_CONTINUE && cv < SYM_CAP && cn_def[cv] != 0 {
        bound = cn_val[cv];
    } else {
        return 0;
    }
    if bound > fv {
        return 0;
    }
    if !(c + 3 == j || (tok_kind[c + 3] == TK_P && tok_val[c + 3] == P_ANDAND)) {
        return 0;
    }
    let d = 0;
    let i = c + 3;
    while i < j fuel MAX_TOK {
        if tok_kind[i] == TK_P {
            let v = tok_val[i];
            if v == P_LP || v == P_LS {
                if d >= MAX_TOK {
                    fail_at(1, 0);
                }
                d = d + 1;
            } else if (v == P_RP || v == P_RS) && d > 0 {
                d = d - 1;
            } else if v == P_OROR && d == 0 {
                return 0;
            }
        }
        i = i + 1;
    }
    let b = j + 2;
    if !(tok_kind[b] == TK_P && tok_val[b] == P_LB) {
        return 0;
    }
    let e = t0_block_end(b);
    if e >= MAX_TOK {
        fail_at(1, 0);
    }
    if e < b + 8 {
        return 0;
    }
    // x = x + 1; first in the body, or last in a body without continue
    // (every iteration that ends adds one to x either way)
    let q = b + 1;
    let top = t0_inc_at(b + 1, xs);
    if top == 0 {
        q = e - 7;
        if !(tok_kind[q - 1] == TK_P && (tok_val[q - 1] == P_SEMI || tok_val[q - 1] == P_LB || tok_val[q - 1] == P_RB)) {
            return 0;
        }
        if t0_inc_at(q, xs) == 0 || !(tok_kind[q + 6] == TK_P && tok_val[q + 6] == P_RB) {
            return 0;
        }
    }
    i = b + 1;
    while i < e fuel MAX_TOK {
        if i != q && tok_kind[i] == TK_IDENT && tok_val[i] == xs && tok_kind[i + 1] == TK_P && (tok_val[i + 1] == P_EQ || tok_val[i + 1] == P_COLON) {
            return 0;
        }
        if top == 0 && tok_kind[i] == TK_IDENT && tok_val[i] == S_CONTINUE {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

// Tokens [t, t + 6) are "x = x + 1 ;".
@total fn t0_inc_at(t: u64, xs: u64) -> u64 {
    if t >= MAX_TOK - 7 {
        return 0;
    }
    if !(tok_kind[t] == TK_IDENT && tok_val[t] == xs && tok_kind[t + 1] == TK_P && tok_val[t + 1] == P_EQ) {
        return 0;
    }
    if !(tok_kind[t + 2] == TK_IDENT && tok_val[t + 2] == xs && tok_kind[t + 3] == TK_P && tok_val[t + 3] == P_PLUS) {
        return 0;
    }
    return tok_kind[t + 4] == TK_NUM && tok_val[t + 4] == 1 && tok_kind[t + 5] == TK_P && tok_val[t + 5] == P_SEMI;
}

// After "while": cond "fuel" (number | const) block.
// The function being compiled is named ct_*.
@total fn t0_ct_fn() -> u64 {
    if il_cur >= MAX_FN {
        return 0;
    }
    let s = fl_sym[il_cur];
    if s >= SYM_CAP {
        return 0;
    }
    let st = sym_start[s];
    if sym_len[s] < 3 || st >= POOL_CAP - 3 {
        return 0;
    }
    return sym_pool[st] == 'c' && sym_pool[st + 1] == 't' && sym_pool[st + 2] == '_';
}

@rec(T0_DEPTH256) fn gen_while(dep: u64) -> u64 {
    if dep == 0 {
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
    // The EOF token comes first.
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
    let fd = gen_slot();
    let counted = t0_counted(j, fv);
    // The checker proved the fuel lasts on every real walk (tl0c/safety.tl
    // sf_while_d: sf_iters' trip bound at most fv, sf_pvs 4 at the "fuel"):
    // no counter either. Not in a ct_ function, whose loops keep the shape
    // crypto/ctx86.tl checks.
    if counted == 0 && t0_pv(j) && t0_ct_fn() == 0 {
        counted = 1;
    }
    if counted == 0 {
        t0_imm(fv);
        t0_loc_store(fd);
    }
    let head = asm_label();
    let end = asm_label();
    // What the loop assigns loses its bound for the whole loop; the
    // condition's bounds hold in the body; all undone after it.
    let c0 = tp;
    // The body is a block: t0_block_end scans from its "{" (from anything
    // else it would meet the function's "}" at depth 0).
    if !(tok_kind[j + 2] == TK_P && tok_val[j + 2] == P_LB) {
        t0_fail(10);
    }
    t0_bm_loop(c0, t0_block_end(j + 2));
    let s0 = bm_n;
    // tl0c/cost.tl: a ct_ loop's condition runs trip + 1 times at the top
    let ct = t0_ct_fn();
    let la = t0_lay_get(T0_LAY_LOOP, TZ_ALIGN_LOOP_DEFAULT);
    if ct {
        // its back edge jumps to the head: the padding before it runs once,
        // ahead of the condition's event
        t0_align(la);
        ic_ev(IC_LOOPC, c0);
    }
    let lt0 = rc_loop_open();
    asm_bind(head);
    if ct == 0 {
        ic_ev(IC_HEAD, c0);
    }
    t0_stmt_tp = tp;
    // The condition and the fuel step run every iteration: their locals
    // are counted at the body's depth (registers, rc_use).
    if n_loops == MAX_LOOPS {
        t0_fail(45);
    }
    n_loops = n_loops + 1;
    t0_cond(dep - 1, end);
    want_kw(S_FUEL);
    t0_adv();
    let body = asm_label();
    if ct == 0 {
        // the bottom condition's back edge jumps to the body: the padding
        // runs once, after the top condition, in its cost segment
        t0_align(la);
    }
    asm_bind(body);
    if ct == 0 {
        ic_ev(IC_LOOP, c0);
    }
    if counted == 0 {
        t0_loc_fuel(fd);
    }
    let nl1 = n_loops;
    if nl1 == 0 {
        fail_at(1, 0);
    }
    n_loops = nl1 - 1;
    t0_cond_marks(c0, j);
    if n_loops == MAX_LOOPS {
        t0_lim(11);
    }
    loop_head[n_loops] = head;
    loop_end[n_loops] = end;
    n_loops = n_loops + 1;
    gen_block(dep - 1);
    let nl2 = n_loops;
    if nl2 == 0 {
        fail_at(1, 0);
    }
    // The condition again at the bottom (each iteration still evaluates it
    // once): its last jump to end, flipped, goes back to the fuel step. Not
    // in a ct_ function: crypto/ctx86.tl checks its loops in the shape with
    // the condition at the top only.
    if t0_ct_fn() {
        n_loops = nl2 - 1;
        asm_jmp(head);
    } else {
        let te = tp;
        tp = c0;
        t0_cond(dep - 1, end);
        tp = te;
        n_loops = nl2 - 1;
        let al = asm_len;
        let nf = asm_n_fixups;
        if nf > 0 && al >= 6 && asm_fix_at[nf - 1] == al - 4 && asm_fix_label[nf - 1] == end && asm_bound_at != al + 1 && asm_code[al - 6] == 0x0f && (asm_code[al - 5] & 0xf0) == 0x80 {
            asm_code[al - 5] = asm_code[al - 5] ^ 1;
            asm_fix_label[nf - 1] = body;
        } else {
            asm_jmp(body);
        }
    }
    ic_ev(IC_POOL, 0);
    rc_loop_close(lt0);
    asm_bind(end);
    bm_n = s0;
    t0_exit = 0;
    let ns = n_slots;
    if ns == 0 {
        fail_at(1, 0);
    }
    n_slots = ns - 1;
    return 0;
}

@rec(T0_DEPTH256) fn gen_stmt(dep: u64) -> u64 {
    if dep == 0 {
        t0_fail(48);
    }
    if tk_is_kw(S_IF) || tk_is_kw(S_WHILE) {
        return gen_stmt1(dep - 1);
    }
    let c = rc_stmt_open();
    gen_stmt1(dep - 1);
    rc_stmt_close(c);
    return 0;
}

@rec(T0_DEPTH256) fn gen_stmt1(dep: u64) -> u64 {
    if dep == 0 {
        t0_fail(48);
    }
    t0_stmt_tp = tp;
    if eat_kw(S_LET) {
        let n = p_ident();
        // 117: a let may not shadow a const (the checks read a const's
        // value wherever its name appears); a bound parameter is no const.
        if n < SYM_CAP && cn_def[n] != 0 && il_kbound(n) == 0 {
            t0_fail(117);
        }
        if eat_p(P_COLON) {
            p_ty();
        }
        want_p(P_EQ);
        // let x = ghost(e); is erased: no slot, no code (tl0c/modes.tl)
        let ge = md_ghost_end(tp);
        if ge != 0 {
            tp = ge;
            return 0;
        }
        gen_value(gen_expr(dep - 1, 1));
        let u = t0_ub_get();
        want_p(P_SEMI);
        let d = gen_slot();
        t0_loc_store(d);
        gen_push_local(n, d);
        t0_bm_set(d, u);
        return 0;
    }
    if eat_kw(S_IF) {
        gen_if(dep - 1);
        return 0;
    }
    if eat_kw(S_WHILE) {
        gen_while(dep - 1);
        return 0;
    }
    if eat_kw(S_RETURN) {
        // il_void: an inlined body whose value is dropped (t0_void_at)
        let vd = il_void != 0 && il_lvl != 0;
        let nr = t0_noret_call(tp);
        if eat_p(P_SEMI) {
            if vd == 0 {
                asm_mov_imm(RAX, 0);
            }
        } else if vd && t0_lone_ret(tp) {
            t0_skip2();
        } else {
            if vd {
                t0_void = t0_void_at(tp);
            }
            gen_value(gen_expr(dep - 1, 1));
            t0_void = 0;
            want_p(P_SEMI);
        }
        if nr {
            // return f(...) of an f that never returns: no path to the end
            return 0;
        }
        asm_jmp(g_ret);
        ic_ev(IC_RET, 0);
        let ic2 = t0_nret;
        if ic2 >= T0_U64_MAX {
            fail_at(1, 0);
        }
        t0_nret = ic2 + 1;
        return 0;
    }
    if eat_kw(S_BREAK) {
        want_p(P_SEMI);
        if n_loops == 0 {
            t0_fail(37);
        }
        asm_jmp(loop_end[n_loops - 1]);
        ic_ev(IC_BRK, 0);
        return 0;
    }
    if eat_kw(S_CONTINUE) {
        want_p(P_SEMI);
        if n_loops == 0 {
            t0_fail(37);
        }
        asm_jmp(loop_head[n_loops - 1]);
        ic_ev(IC_CONT, 0);
        return 0;
    }
    let s0 = tp;
    t0_void = t0_void_at(s0);
    let k = gen_expr(dep - 1, 1);
    t0_void = 0;
    if eat_p(P_EQ) {
        // a store to anything but a local may write a unique span's bytes
        if md_cse_n != 0 && (k != T0_K_NAME || gen_local(r_sym) == 0) {
            md_cse_all();
        }
        // A target starts with its name: the checker finds assignments by
        // the tokens x = and g[k] =, so (x) = E or (g)[k] = E would change a
        // place where it does not look (a fuel or index proof would still
        // hold its old facts).
        if s0 >= MAX_TOK || tok_kind[s0] != TK_IDENT {
            t0_fail(36);
        }
        if k == T0_K_NAME {
            let d = gen_local(r_sym);
            if d != 0 {
                if t0_update(dep - 1, d - 1) {
                    // x = x op E in place: x's bound is gone.
                    t0_bm_set(d - 1, T0_NOB);
                    return 0;
                }
                gen_value(gen_expr(dep - 1, 1));
                let u = t0_ub_get();
                want_p(P_SEMI);
                t0_loc_store(d - 1);
                t0_bm_set(d - 1, u);
                return 0;
            }
        }
        if k == T0_K_NAME {
            let g = t0_gscalar(r_sym);
            if g != 0 {
                // [disp32] = rax (a u8 above 255 traps)
                let rs = r_sym;
                if rs >= SYM_CAP {
                    fail_at(1, 0);
                }
                let a = gv_addr[rs];
                gen_value(gen_expr(dep - 1, 1));
                want_p(P_SEMI);
                if g == 1 {
                    asm_b3(0x48, 0x89, 0x04);
                } else {
                    asm_cmp_rax_255();
                    asm_jcc(ASM_CC_A, t0_g_trap);
                    asm_b2(0x88, 0x04);
                }
                asm_byte(0x25);
                asm_u32(a);
                return 0;
            }
        }
        let t = gen_to_place(k);
        if t >= MAX_TY {
            fail_at(1, 0);
        }
        let tk = ty_kind[t];
        if (tk == TYK_U64 || tk == TYK_U8) && t0_store(dep - 1, tk) {
            return 0;
        }
        if (tk == TYK_U64 || tk == TYK_U8) && t0_ea_end != 0 && t0_ea_end == asm_len && ((t0_ea_b == 16 && t0_ea_i == 0) || (t0_ea_b == 0 && t0_ea_i == 16)) {
            // The pending lea reads only rax ([rax * 2^s + disp32], a
            // global's element, or [rax + disp]): push rax instead of the
            // address and store through [rcx * 2^s + disp] (or [rcx +
            // disp]), the same order and traps.
            let eb = 16;
            let ei = 16;
            if t0_ea_b == 0 {
                eb = 1;
            } else {
                ei = 1;
            }
            let es = t0_ea_s;
            let ed = t0_ea_d;
            t0_rewind(t0_ea_at);
            t0_ea_end = 0;
            asm_push_rax();
            gen_value(gen_expr(dep - 1, 1));
            let u = t0_ub_get();
            want_p(P_SEMI);
            asm_pop_rcx();
            if tk == TYK_U64 {
                t0_ea_emit(1, 0x89, 0, 0, eb, ei, es, ed);
            } else {
                if u > 255 {
                    asm_cmp_rax_255();
                    asm_jcc(ASM_CC_A, t0_g_trap);
                }
                t0_ea_emit(0, 0x88, 0, 0, eb, ei, es, ed);
            }
            return 0;
        }
        asm_push_rax();
        gen_value(gen_expr(dep - 1, 1));
        let u = t0_ub_get();
        want_p(P_SEMI);
        asm_pop_rcx();
        if tk == TYK_U64 {
            asm_store_mrcx_rax();
        } else if tk == TYK_U8 {
            if u <= 255 {
                asm_store_mrcx_al();
            } else {
                asm_store_u8(t0_g_trap);
            }
        } else {
            t0_fail(36);
        }
        return 0;
    }
    gen_value(k);
    want_p(P_SEMI);
    // An expression statement drops its value: a store's trailing mov rax,
    // rcx (or the register it stored from) goes.
    let al = asm_len;
    if t0_sv_end != 0 && t0_sv_end == al && asm_bound_at != al + 1 && al >= 3 && (asm_code[al - 3] | 4) == 0x4c && asm_code[al - 2] == 0x89 && (asm_code[al - 1] & 0xc7) == 0xc0 {
        t0_rewind(al - 3);
        t0_sv_end = 0;
        t0_st_end = 0;
        t0_ub_end = 0;
        t0_cc_end = 0;
        t0_ea_end = 0;
    } else if t0_vz_end != 0 && t0_vz_end == al && asm_bound_at != al + 1 && al >= 2 && asm_code[al - 2] == 0x31 && asm_code[al - 1] == 0xc0 {
        // vcopy's and vzero's xor eax, eax goes too.
        t0_rewind(al - 2);
        t0_vz_end = 0;
        t0_st_end = 0;
        t0_ub_end = 0;
        t0_cc_end = 0;
        t0_ea_end = 0;
    }
    return 0;
}

// ---- updates in place ----
// x = x op E; with x a local, op one of + - & | ^ (or a shift by a number
// below 64) and nothing in E outside parentheses that binds as loosely as
// op (so it is x op (E)) works on x itself: E's value (or E itself when it
// is a lone number, const or local) goes into rax or rcx and op x, it; + and
// - still trap on the carry (x's half-written value dies with the program).

// op the local at d with register s (op one of the REX.W r/m64, r64
// opcodes 01 09 21 29 31).
@total fn t0_loc_rmw(op: u64, d: u64, s: u64) -> u64 {
    let r = rc_use(d);
    if r == 0 {
        asm_rex(1, s, 0);
        asm_byte(op);
        asm_byte(0x85 | ((s & 7) << 3));
        asm_u32(d);
        return 0;
    }
    r = r - 1;
    asm_rex(1, s, r);
    asm_byte(op);
    asm_byte(0xc0 | ((s & 7) << 3) | (r & 7));
    return 0;
}

// The opcode byte b (81 or c1) and /ext on the local at d; the caller
// emits the immediate.
@total fn t0_loc_rmi(b: u64, ext: u64, d: u64) -> u64 {
    let r = rc_use(d);
    if r == 0 {
        asm_b3(0x48, b, 0x85 | (ext << 3));
        asm_u32(d);
        return 0;
    }
    r = r - 1;
    asm_rex(1, 0, r);
    asm_byte(b);
    asm_byte(0xc0 | (ext << 3) | (r & 7));
    return 0;
}

// At tp after "x =" for the local x at d: x op E; compiled in place, or 0
// (nothing consumed).
@rec(T0_DEPTH256) fn t0_update(dep: u64, d: u64) -> u64 {
    if dep == 0 {
        t0_fail(48);
    }
    let p = tp;
    if p >= MAX_TOK - 4 {
        fail_at(1, 0);
    }
    if tok_kind[p] != TK_IDENT || tok_val[p] <= S_CONTINUE {
        return 0;
    }
    let gl = gen_local(tok_val[p]);
    if gl == 0 || gl - 1 != d {
        return 0;
    }
    let lv = t0_level_at(p + 1);
    let op = tok_val[p + 1];
    if lv == 0 || !(op == P_PLUS || op == P_MINUS || op == P_AMP || op == P_PIPE || op == P_CARET || op == P_SHL || op == P_SHR) {
        return 0;
    }
    // E: up to the ";" with nothing as loose as op outside parentheses.
    let t = p + 2;
    let depth = 0;
    while t < MAX_TOK fuel MAX_TOK {
        if depth >= MAX_TOK {
            fail_at(1, 0);
        }
        let kd = tok_kind[t];
        if kd == TK_EOF {
            return 0;
        }
        if kd == TK_P {
            let v = tok_val[t];
            if v == P_LP || v == P_LS {
                depth = depth + 1;
            } else if v == P_RP || v == P_RS {
                if depth == 0 {
                    return 0;
                }
                depth = depth - 1;
            } else if depth == 0 {
                if v == P_SEMI {
                    break;
                }
                let l2 = t0_level_at(t);
                if l2 != 0 && l2 <= lv {
                    return 0;
                }
            }
        }
        t = t + 1;
    }
    // Past the EOF token: no ";".
    if t >= MAX_TOK {
        return 0;
    }
    let simple = t0_simple_at(p + 2, P_SEMI);
    if op == P_SHL || op == P_SHR {
        if simple == 0 || sa_k != 1 || sa_v > 63 {
            return 0;
        }
        // shl / shr x, imm8
        if op == P_SHL {
            t0_loc_rmi(0xc1, 4, d);
        } else {
            t0_loc_rmi(0xc1, 5, d);
        }
        asm_byte(sa_v);
        tp = p + 4;
        return 1;
    }
    let rm = t0_op_rm(op);
    if rm < 2 {
        fail_at(1, 0);
    }
    let rmw = rm - 2;
    if simple {
        tp = p + 4;
        if sa_k == 1 && sa_v == 0 && (op == P_PLUS || op == P_MINUS || op == P_PIPE || op == P_CARET) {
            // x op= 0 leaves x as it is (and + 0 or - 0 can't carry)
            return 1;
        }
        if sa_k == 1 && sa_v < 0x80000000 {
            // op x, imm32 (81 /ext: add 0, or 1, and 4, sub 5, xor 6)
            let ext = 0;
            if op == P_PIPE {
                ext = 1;
            } else if op == P_AMP {
                ext = 4;
            } else if op == P_MINUS {
                ext = 5;
            } else if op == P_CARET {
                ext = 6;
            }
            t0_loc_rmi(0x81, ext, d);
            asm_u32(sa_v);
        } else if sa_k == 1 {
            asm_mov_imm(RCX, sa_v);
            t0_loc_rmw(rmw, d, 1);
        } else {
            let r = rc_use(sa_v);
            if r == 0 {
                // mov rcx, [rbp + disp32] (counted twice, as t0_loc_rcx did)
                rc_bump(sa_v);
                asm_b3(0x48, 0x8b, 0x8d);
                asm_u32(sa_v);
                r = 2;
            }
            t0_loc_rmw(rmw, d, r - 1);
        }
    } else {
        tp = p + 2;
        gen_value(gen_expr(dep - 1, lv + 1));
        want_p(P_SEMI);
        t0_loc_rmw(rmw, d, 0);
    }
    if (op == P_PLUS || op == P_MINUS) && t0_pv(p + 1) == 0 {
        asm_jcc(CC_B, t0_g_trap);
    }
    return 1;
}

// ---- depth-free functions ----
// r10 counts the call depth so that a chain of calls deeper than
// ASM_MAX_DEPTH traps (t0_depth_guard, il_guard). A function on no cycle
// of the call graph (tl0c/safety.tl sf_graph, sf_cyc: every call is
// direct), with no cycle above it (t0_dfa, the longest chain of calls from
// a function nobody calls down to it) or below it (t0_dfh, the longest
// chain under it), and t0_dfa + t0_dfh + T0_DF_SLACK under ASM_MAX_DEPTH,
// is depth-free: every chain through it is shorter than ASM_MAX_DEPTH, so
// no depth trap can fire on one, and r10 (which then may count fewer
// frames than are live, never more) cannot make one fire either. It
// compiles with no depth guard, no inlined calls' guards, no decrement in
// its epilogue and no inline-level bumps around its calls: it neither
// reads nor writes r10.
const T0_DF_SLACK = 128;
var t0_dfa: [u64; SF_FN];
var t0_dfh: [u64; SF_FN];
var t0_dfree: [u8; SF_FN];
// the function being compiled is depth-free
var t0_df: u64;
var t0_ndf: u64;

@total fn t0_dsat(x: u64) -> u64 {
    if x >= ASM_MAX_DEPTH {
        return ASM_MAX_DEPTH;
    }
    return x + 1;
}

// After the checks, before the functions compile: t0_dfree per function.
fn t0_depth_free() -> u64 {
    let n = n_fl;
    if n > SF_FN {
        return 0;
    }
    // a program that reads calldepth() reads r10: none is depth-free
    let t = 0;
    while t < t0_n_tok && t < MAX_TOK - 1 fuel MAX_TOK {
        if tok_kind[t] == TK_IDENT && tok_val[t] == S_CALLDEPTH && tok_kind[t + 1] == TK_P && tok_val[t + 1] == P_LP {
            return 0;
        }
        t = t + 1;
    }
    let i = 0;
    while i < n fuel SF_FN {
        t0_dfree[i] = 0;
        if sf_cyc[i] != 0 {
            t0_dfa[i] = ASM_MAX_DEPTH;
            t0_dfh[i] = ASM_MAX_DEPTH;
        } else {
            t0_dfa[i] = 0;
            t0_dfh[i] = 0;
        }
        i = i + 1;
    }
    // relax both to their fixed point (monotone, capped at ASM_MAX_DEPTH)
    let more = 1;
    let r = 0;
    while more && r < 512 fuel 512 {
        more = 0;
        r = r + 1;
        i = 0;
        while i < n fuel SF_FN {
            let en = sf_en[i];
            let ef = sf_ef[i];
            if en > SF_MAXE || ef > SF_MAXE {
                fail_at(1, 0);
            }
            let e = 0;
            while e < en fuel SF_MAXE {
                let x = ef + e;
                if x >= SF_MAXE {
                    fail_at(1, 0);
                }
                let c = sf_edge[x];
                if c >= n {
                    fail_at(1, 0);
                }
                let na = t0_dsat(t0_dfa[i]);
                if na > t0_dfa[c] {
                    t0_dfa[c] = na;
                    more = 1;
                }
                let nh = t0_dsat(t0_dfh[c]);
                if nh > t0_dfh[i] {
                    t0_dfh[i] = nh;
                    more = 1;
                }
                e = e + 1;
            }
            i = i + 1;
        }
    }
    if more {
        // not settled: every function keeps its guard
        return 0;
    }
    i = 0;
    while i < n fuel SF_FN {
        let a = t0_dfa[i];
        let h = t0_dfh[i];
        let s = fl_sym[i];
        if s >= SYM_CAP {
            fail_at(1, 0);
        }
        if sf_cyc[i] == 0 && sf_fi[s] == i + 1 && a < ASM_MAX_DEPTH && h < ASM_MAX_DEPTH {
            if a + h + T0_DF_SLACK < ASM_MAX_DEPTH {
                t0_dfree[i] = 1;
                t0_ndf = wadd(t0_ndf, 1);
            }
        }
        i = i + 1;
    }
    return 0;
}

// tlc build0 sums: "depth-free D of N, r10 free R": the depth-free
// functions, and those whose every callee, to the leaves, is depth-free
// too (no code they run reads r10; register allocation may use r10 there,
// as a callee-saved register while a caller that counts keeps it).
var t0_rfree: [u8; SF_FN];
var t0_dftxt: [u8; 32] = "depth-free \0 of \0, r10 free \0";

@total fn t0_dfw(w: u64) -> u64 {
    let i = 0;
    let k = 0;
    while k < w && i < 32 fuel 32 {
        if t0_dftxt[i] == 0 {
            k = k + 1;
        }
        i = i + 1;
    }
    while i < 32 && t0_dftxt[i] != 0 fuel 32 {
        put(t0_dftxt[i]);
        i = i + 1;
    }
    return 0;
}

fn t0_df_report() -> u64 {
    t0_ndf = 0;
    t0_depth_free();
    let n = n_fl;
    if n > SF_FN {
        return 0;
    }
    let i = 0;
    while i < n fuel SF_FN {
        t0_rfree[i] = t0_dfree[i];
        i = i + 1;
    }
    let more = 1;
    let r = 0;
    while more && r < 512 fuel 512 {
        more = 0;
        r = r + 1;
        i = 0;
        while i < n fuel SF_FN {
            if t0_rfree[i] != 0 {
                let en = sf_en[i];
                let ef = sf_ef[i];
                if en > SF_MAXE || ef > SF_MAXE {
                    fail_at(1, 0);
                }
                let e = 0;
                while e < en fuel SF_MAXE {
                    let x = ef + e;
                    if x >= SF_MAXE {
                        fail_at(1, 0);
                    }
                    let c = sf_edge[x];
                    if c >= SF_FN {
                        fail_at(1, 0);
                    }
                    if t0_rfree[c] == 0 {
                        t0_rfree[i] = 0;
                        more = 1;
                    }
                    e = e + 1;
                }
            }
            i = i + 1;
        }
    }
    let nr = 0;
    i = 0;
    while i < n fuel SF_FN {
        if t0_rfree[i] != 0 && more == 0 {
            nr = wadd(nr, 1);
        }
        i = i + 1;
    }
    t0_dfw(0);
    put_num(t0_ndf);
    t0_dfw(1);
    put_num(n);
    t0_dfw(2);
    put_num(nr);
    put(10);
    return 0;
}

// ---- functions and the program ----

// Function i of the source: prologue, depth guard, parameters, body,
// rax = 0, the ret label, epilogue; the frame size patched last.
fn gen_func(i: u64) -> u64 {
    let s = fl_sym[i];
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    // its entry aligned (TL_ALIGN_FN): between functions, where nothing
    // falls through, outside both functions' cost ranges (ic_fn)
    t0_align(t0_lay_get(T0_LAY_FN, TZ_ALIGN_FN_DEFAULT));
    if gn_memo_on(s) {
        // its memo, then its body (tl0c/gens.tl)
        asm_bind(gn_emit_memo(s));
    } else {
        asm_bind(fn_label[s]);
    }
    il_cur = i;
    if i >= SF_FN {
        fail_at(1, 0);
    }
    t0_df = t0_dfree[i];
    // Pass 1 counts local accesses; its code is rewound.
    let a_len = asm_len;
    let a_labels = asm_n_labels;
    let a_fix = asm_n_fixups;
    rc_mode = 1;
    rc_t = 1;
    rc_nlp = 0;
    rc_ncp = 0;
    rc_nrg = 0;
    rc_nst = 1;
    rc_cs = 0;
    rc_bad = 0;
    rc_lr = 0;
    t0_ncall = 0;
    t0_vol = 0;
    t0_leaf = 0;
    t0_ilx = 0;
    t0_ilh = 0;
    gen_func_body(i);
    let slots = max_slots;
    t0_leaf = t0_ncall == 0;
    t0_ilh = 1;
    t0_rewind(a_len);
    asm_n_labels = a_labels;
    asm_n_fixups = a_fix;
    t0_cc_end = 0;
    t0_st_end = 0;
    t0_im_end = 0;
    t0_sv_end = 0;
    t0_vz_end = 0;
    rc_mode = 0;
    let fs = fl_sym[i];
    if fs >= SYM_CAP {
        fail_at(1, 0);
    }
    rc_np = fn_np[fs];
    let n1 = rc_t;
    let bad1 = rc_bad;
    // A huge function (rc_assign's loops grow with ranges times loops and
    // candidates) keeps the whole-function allocation: compile time stays
    // linear in deeply nested programs.
    if rc_nrg > 4096 || rc_nlp > 1024 || rc_ncp > 4096 || rc_nrg * (rc_nlp + 1) > 1048576 {
        bad1 = 1;
    }
    rc_save_base = slots;
    if bad1 == 0 {
        rc_assign();
        rc_lr = 1;
        rc_t = 1;
        ic_fn(i, 1);
        gen_func_body(i);
        ic_fn(i, 0);
        if max_slots != slots {
            t0_fail(45);
        }
        rc_lr = 0;
    }
    if bad1 != 0 || rc_bad != 0 || rc_t != n1 {
        // the fallback (above): rewind and compile it again
        t0_rewind(a_len);
        asm_n_labels = a_labels;
        asm_n_fixups = a_fix;
        t0_cc_end = 0;
        t0_st_end = 0;
        t0_im_end = 0;
        t0_sv_end = 0;
        let q = 0;
        while q < rc_n && q < RC_N fuel RC_N {
            let k = rc_list[q];
            if k >= RC_N {
                fail_at(1, 0);
            }
            rc_reg[k] = 0;
            q = q + 1;
        }
        rc_assign1();
        // ic_fn starts the function's cost events again here: the dropped
        // attempt's events fall outside its range
        ic_fn(i, 1);
        gen_func_body(i);
        ic_fn(i, 0);
        if max_slots != slots {
            t0_fail(45);
        }
    }
    t0_leaf = 0;
    t0_ilh = 0;
    t0_ilx = 0;
    t0_df = 0;
    rc_clear();
    return 0;
}

// Function i's @pre on entry, when some call did not prove it (an
// unchecked caller compiles so; tl0c/safety.tl sf_pv_ck): its condition,
// compiled as an if's, jumps to the trap when false, so every fact the
// checker drew from the @pre holds in the body and past it (the sums it
// proves compile without their trap); first its span lengths
// (t0_span_entry), except in a copy inlined at a call (cs: the token after
// its "("; MAX_TOK for the function itself) every real walk proved them
// at (sf_pv_cs). Leaves tp anywhere.
@rec(T0_DEPTH256) fn t0_pre_entry(dep: u64, i: u64, cs: u64) -> u64 {
    if dep == 0 {
        t0_fail(48);
    }
    if i >= MAX_FN {
        fail_at(1, 0);
    }
    if sf_pv_sck(i) && sf_pv_cs(cs) == 0 {
        t0_span_entry(i);
    }
    if sf_pv_ck(i) == 0 {
        return 0;
    }
    let s = fl_sym[i];
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    let ps = sf_pret[s];
    if ps == 0 || ps >= MAX_TOK {
        fail_at(1, 0);
    }
    tp = ps;
    t0_stmt_tp = ps;
    t0_cond(dep - 1, t0_g_trap);
    return 0;
}

// Function i's @span lengths on entry, when some call did not prove a
// @span or an unwalked caller may call it (tl0c/safety.tl sf_pv_sck): each
// @span(p, n * K) (K 1 unscaled) is n <= 2^47 / K, else the trap. That is
// the interval the checker gave n on entry (region.tl rg_spans: K * n
// mapped bytes lie below 2^47), so it, and every fact drawn from it, holds
// in the body. A constant length gives no interval and is not checked;
// the region facts a span gives keep their traps where sf_pv_taint says.
// In an inlined copy (bound parameters in force) a parameter bound to a
// constant loads as one; the spans are read with those bindings out of
// force, as the checker read them. Leaves tp anywhere.
@total fn t0_span_entry(i: u64) -> u64 {
    if i >= MAX_FN {
        fail_at(1, 0);
    }
    let y = fl_sym[i];
    if y >= SYM_CAP {
        fail_at(1, 0);
    }
    let np = fn_np[y];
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
            // rax = n; n >= 2^47 / K + 1 traps
            let pt = il_ptok(i, nk);
            if pt >= MAX_TOK - 1 || t0_simple_at(pt, P_COLON) == 0 {
                fail_at(1, 0);
            }
            t0_load_simple(pt, P_COLON, RAX);
            asm_mov_imm(RCX, SF_ADDR_TOP / ss + 1);
            asm_b3(0x48, 0x39, 0xc8);       // cmp rax, rcx
            asm_jcc(CC_AE, t0_g_trap);
        }
        let st = 4;
        if sw == 3 {
            st = 6;
        }
        t = t + st;
    }
    return 0;
}

// The depth guard and the epilogue's decrement on r10, which holds the
// call depth for the whole program (_start zeroes it; the allocator never
// hands it out; syscalls and call2 keep it): the same count and the same
// trap as a counter in memory, without its store-to-load chain per call.
@total fn t0_depth_guard() -> u64 {
    if t0_df {
        return 0;
    }
    // pass 2: the inlined calls' guards too (t0_ilx: depth + x > MAX traps,
    // r10 + x > MAX at the call, as il_guard's compare did)
    let x = 0;
    if t0_ilh && t0_ilx <= 64 {
        x = t0_ilx;
    }
    if t0_ilh && t0_ilx > 64 {
        fail_at(1, 0);
    }
    if t0_leaf {
        // a leaf: cmp r10, MAX - (x - 1); jae trap (depth + 1 > MAX, r10 + x > MAX)
        asm_b3(0x49, 0x81, 0xfa);
        if x > 1 {
            asm_u32(ASM_MAX_DEPTH - x + 1);
        } else {
            asm_u32(ASM_MAX_DEPTH);
        }
        asm_jcc(CC_AE, t0_g_trap);
        return 0;
    }
    // inc r10; cmp r10, MAX - x; ja trap
    asm_b3(0x49, 0xff, 0xc2);
    asm_b3(0x49, 0x81, 0xfa);
    asm_u32(ASM_MAX_DEPTH - x);
    asm_jcc(ASM_CC_A, t0_g_trap);
    return 0;
}

// --depth; mov rsp, rbp; pop rbp; ret.
@total fn t0_epilogue() -> u64 {
    if t0_leaf == 0 && t0_df == 0 {
        // dec r10
        asm_b3(0x49, 0xff, 0xca);
    }
    asm_mov_rsp_rbp();
    asm_pop_rbp();
    asm_ret();
    return 0;
}

fn gen_func_body(i: u64) -> u64 {
    let s = fl_sym[i];
    tp = fl_tok[i];
    g_ret = asm_label();
    let frame_at = asm_prologue();
    t0_depth_guard();
    n_loc = 0;
    il_lb = 0;
    il_lvl = 0;
    bm_n = 0;
    bm_off = 0;
    t0_ub_end = 0;
    t0_ea_end = 0;
    if s >= SYM_CAP {
        fail_at(1, 0);
    }
    // ghost parameters have no slot or register (tl0c/modes.tl)
    let np = md_np(s);
    let k = 0;
    want_p(P_LP);
    let steps = 0;
    while steps < MAX_TOK && eat_p(P_RP) == 0 fuel MAX_TOK {
        let p = p_ident();
        // 117: nor may a parameter.
        if p < SYM_CAP && cn_def[p] != 0 {
            t0_fail(117);
        }
        want_p(P_COLON);
        p_ty();
        let gh = md_ghost_arg(s, steps);
        let rh = md_ty_hi1(s, steps);
        if gh == 0 {
            // decl_fn counted these parameters: k < np.
            if k >= MAX_TOK || np > MAX_TOK {
                fail_at(1, 0);
            }
            let k1 = k + 1;
            if k1 > np {
                fail_at(1, 0);
            }
            let pd = 16 + 8 * (np - k1);
            let sb = rc_save_base;
            let nu = rc_nused;
            if rc_mode == 0 && np >= 1 && np <= T0_RA_MAX && sb < 0x10000000 && nu <= 16 {
                // a register argument the allocator left in memory: its slot
                // after the saved registers
                let rk = rc_key(pd);
                if rk >= RC_N {
                    fail_at(1, 0);
                }
                if rc_reg[rk] == 0 {
                    pd = asm_neg32(8 * (sb + nu + k1));
                }
            }
            gen_push_local(p, pd);
            // a refined parameter (type T = u64 where self < N): every caller
            // proved it (198), so it starts with its bound
            if rh != 0 {
                t0_bm_set(pd, rh - 1);
            }
            k = k1;
        }
        if eat_p(P_COMMA) == 0 {
            want_p(P_RP);
            break;
        }
        steps = steps + 1;
    }
    if eat_p(P_ARROW) {
        p_ty();
    }
    // The registers in use: saved after the frame's slots, then the
    // parameters that live in one loaded.
    let base = rc_save_base;
    // A max_slots: the frame's 8 * slots bytes fit an i32 displacement.
    if base >= 0x10000000 {
        fail_at(1, 0);
    }
    let j = 0;
    while j < rc_nused fuel 16 {
        rc_frame_reg(1, rc_used[j], asm_neg32(8 * (base + 1 + j)));
        j = j + 1;
    }
    k = 0;
    if np > MAX_TOK {
        fail_at(1, 0);
    }
    while k < np && rc_mode == 0 fuel MAX_TOK {
        let d = 16 + 8 * k;
        let rk = rc_key(d);
        if rk >= RC_N {
            fail_at(1, 0);
        }
        let r = rc_reg[rk];
        let nu = rc_nused;
        if np >= 1 && np <= T0_RA_MAX && nu <= 16 && k < np {
            // the argument in register k: into its register or its slot
            if r != 0 {
                t0_mov_rr(r - 1, k);
            } else {
                let t = np - k;
                rc_frame_reg(1, k, asm_neg32(8 * (base + nu + t)));
            }
        } else if r != 0 {
            rc_frame_reg(0, r - 1, d);
        }
        k = k + 1;
    }
    n_slots = 0;
    max_slots = 0;
    let bt = tp;
    t0_pre_entry(T0_DEPTH256, i, MAX_TOK);
    tp = bt;
    // unique spans' kept loads (tl0c/modes.tl): their hidden locals first
    md_cse_begin(i);
    gen_block(T0_DEPTH256);
    md_cse_n = 0;
    asm_mov_imm(RAX, 0);
    asm_bind(g_ret);
    ic_ev(IC_EPI, 0);
    // a generation's ender empties its memos and caches (tl0c/gens.tl)
    gn_emit_clear(s);
    j = 0;
    while j < rc_nused fuel 16 {
        rc_frame_reg(0, rc_used[j], asm_neg32(8 * (base + 1 + j)));
        j = j + 1;
    }
    t0_epilogue();
    if rc_mode == 1 {
        asm_patch_i32(frame_at, asm_frame_size(max_slots));
    } else {
        let ns = base + rc_nused;
        if t0_ra(np) {
            ns = ns + np;
        }
        asm_patch_i32(frame_at, asm_frame_size(ns));
    }
    return 0;
}

// The shared routines the intrinsics call (Gen::runtime): mmap,
// arena_alloc and argv.
@total fn gen_runtime() -> u64 {
    // mmap: rax = len -> rax = a fresh zeroed private mapping.
    asm_bind(l_mmap);
    asm_b3(0x48, 0x89, 0xc6);
    asm_b2(0x31, 0xff);
    asm_byte(0xba);
    asm_u32(3);
    asm_b3(0x41, 0xba, 0x22);
    asm_b3(0x40, 0, 0);
    asm_b3(0x49, 0xc7, 0xc0);
    asm_u32(0xffffffff);
    asm_b3(0x45, 0x31, 0xc9);
    asm_byte(0xb8);
    asm_u32(9);
    asm_syscall();
    asm_b3(0x48, 0x3d, 0x00);
    asm_b3(0xf0, 0xff, 0xff);
    asm_jcc(ASM_CC_A, t0_g_trap);
    // The mapping asks for transparent huge pages (madvise(base, len,
    // MADV_HUGEPAGE), its answer ignored; rsi still holds len): push rax;
    // mov rdi, rax; mov edx, 14; mov eax, 28; syscall; pop rax.
    asm_byte(0x50);
    asm_b3(0x48, 0x89, 0xc7);
    asm_byte(0xba);
    asm_u32(14);
    asm_byte(0xb8);
    asm_u32(28);
    asm_syscall();
    asm_byte(0x58);
    asm_ret();
    // arena_alloc: rax = bytes -> rax = zeroed, 8-aligned memory.
    let have = asm_label();
    asm_bind(l_arena);
    asm_b2(0x48, 0x83);
    asm_b2(0xc0, 0x07);
    asm_jcc(CC_B, t0_g_trap);
    asm_b2(0x48, 0x83);
    asm_b2(0xe0, 0xf8);
    asm_b3(0x48, 0x89, 0xc2);
    asm_mov_imm(RCX, rt_vars);
    asm_b3(0x48, 0x8b, 0x01);
    asm_test_rax();
    asm_jcc(CC_NE, have);
    asm_byte(0x52);
    if rs_used {
        // The size: [rt_vars + 24] (arena_reserve's), 1 GiB when 0, kept
        // there: movabs rcx, rt_vars; mov rax, [rcx + 24]; test rax, rax;
        // jne sized; movabs rax, size; mov [rcx + 24], rax; sized:
        let sized = asm_label();
        asm_mov_imm(RCX, rt_vars);
        asm_b2(0x48, 0x8b);
        asm_b2(0x41, 0x18);
        asm_test_rax();
        asm_jcc(CC_NE, sized);
        asm_mov_imm(RAX, T0_ARENA_SIZE);
        asm_b2(0x48, 0x89);
        asm_b2(0x41, 0x18);
        asm_bind(sized);
    } else {
        asm_mov_imm(RAX, T0_ARENA_SIZE);
    }
    asm_call(l_mmap);
    asm_pop_rdx();
    asm_mov_imm(RCX, rt_vars);
    asm_b3(0x48, 0x89, 0x01);
    if rs_used {
        // mov rcx, [rcx + 24]
        asm_b2(0x48, 0x8b);
        asm_b2(0x49, 0x18);
    } else {
        asm_mov_imm(RCX, T0_ARENA_SIZE);
    }
    asm_b2(0x48, 0x8d);
    asm_b2(0x34, 0x08);
    asm_mov_imm(RCX, rt_vars);
    asm_b2(0x48, 0x89);
    asm_b2(0x71, 0x08);
    asm_bind(have);
    asm_b3(0x48, 0x89, 0xc6);
    asm_b3(0x48, 0x01, 0xd6);
    asm_jcc(CC_B, t0_g_trap);
    asm_b2(0x48, 0x3b);
    asm_b2(0x71, 0x08);
    asm_jcc(ASM_CC_A, t0_g_trap);
    asm_b3(0x48, 0x89, 0x31);
    asm_ret();
    // argv: rdi = i, rsi = destination, rdx = cap -> rax = bytes copied.
    let top = asm_label();
    let done = asm_label();
    asm_bind(l_argv);
    asm_mov_imm(RCX, t0_rt_at(16));
    asm_b3(0x48, 0x8b, 0x09);
    asm_b3(0x48, 0x8b, 0x01);
    asm_b3(0x48, 0x39, 0xc7);
    asm_jcc(CC_AE, t0_g_trap);
    asm_b3(0x4c, 0x8b, 0x44);
    asm_b2(0xf9, 0x08);
    asm_b2(0x31, 0xc0);
    asm_bind(top);
    asm_b3(0x45, 0x0f, 0xb6);
    asm_b2(0x0c, 0x00);
    asm_b3(0x45, 0x85, 0xc9);
    asm_jcc(CC_E, done);
    asm_b3(0x48, 0x39, 0xd0);
    asm_jcc(CC_AE, t0_g_trap);
    asm_b3(0x44, 0x88, 0x0c);
    asm_byte(0x06);
    asm_b2(0x48, 0x83);
    asm_b2(0xc0, 0x01);
    asm_jmp(top);
    asm_bind(done);
    asm_ret();
    return 0;
}

// Gen::program: _start, the trap, the runtime, every function, fixups.
fn gen_program() -> u64 {
    t0_g_trap = asm_label();
    l_arena = asm_label();
    l_mmap = asm_label();
    l_argv = asm_label();
    // TL_TEXT_PAD: NOPs at the entry point, before _start's code, so the
    // whole program moves by that many bytes (they run once).
    t0_pad(t0_lay_get(T0_LAY_PAD, 0));
    // _start: save the initial rsp (only with the runtime); rax = main();
    // exit(rax); then the trap and the runtime routines.
    if rt_used {
        asm_mov_imm(RCX, t0_rt_at(16));
        asm_b3(0x48, 0x89, 0x21);
        // The RW segment (vaddr 0x10000000, data_size bytes, mostly zero
        // pages) asks for transparent huge pages, the answer ignored:
        // mov edi, 0x10000000; movabs rsi, data_size; mov edx, 14;
        // mov eax, 28; syscall (before the carry register is set: it
        // clobbers rcx and r11).
        asm_byte(0xbf);
        asm_u32(0x10000000);
        asm_b2(0x48, 0xbe);
        asm_u64(data_size);
        asm_byte(0xba);
        asm_u32(14);
        asm_byte(0xb8);
        asm_u32(28);
        asm_syscall();
    }
    if cy_used {
        // The carry register starts at 0: xor r11d, r11d.
        asm_b3(0x45, 0x31, 0xdb);
    }
    asm_b3(0x45, 0x31, 0xd2);   // the depth starts at 0: xor r10d, r10d
    t0_cpu_l = asm_label();
    asm_call(t0_cpu_l);         // the AVX2 check, or a lone ret
    asm_start(fn_label[S_MAIN], t0_g_trap);
    if rt_used {
        gen_runtime();
    }
    il_scan();
    t0_depth_free();
    let i = 0;
    while i < n_fl fuel MAX_FN {
        gen_func(i);
        i = i + 1;
    }
    t0_cpu_check();
    asm_finish();
    return 0;
}
@halts("the compiler: a bad program or a full table stops it with its error code");
