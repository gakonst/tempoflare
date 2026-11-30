// tvx intrinsics (prefix tvi_): the term rewrites for tl0c's constant
// division sequences (gen.tl t0_magic_divmod, t0_div_test), and the effect
// models of the system intrinsics, call2 and the wide memory forms that
// src.tl and x86s.tl share.
//
// Constant division. tl0c divides by a constant d (3 <= d < 2^63, not a
// power of two) with a multiply (Granlund and Montgomery 1994): either
// mulhi(x, m) >> s, or with a 65-bit magic 2^64 + m,
// (t + ((x - t) >> 1)) >> s with t = mulhi(x, m). Neither names d. When
// tvt_shr meets one of these shapes, tvi_magic_d finds the one d the
// constants can stand for and checks, exactly in 128 bits, their theorem
// 4.2's condition for it: 2^(64+L) <= M * d <= 2^(64+L) + 2^L, where M is
// the full magic (m, or 2^64 + m) and L the total shift past the high
// word (s, or s + 1 for the 65-bit form, whose (t + ((x - t) >> 1)) is
// (x + t) >> 1 = floor(x * (2^64 + m) / 2^65) without the 65th bit). The
// condition gives floor(x * M / 2^(64+L)) = floor(x / d) for every x <
// 2^64, so the shape is rewritten to UDIV(x, d), the term the source's
// x / d builds. A remainder by a nonzero constant is the linear form
// x - d * UDIV(x, d) on both sides (tvt_urem), which is what tl0c's
// imul and sub compute from the quotient.
//
// Divisibility (t0_div_test): ror(x * inv, k) <= (2^64 - 1) / d holds
// exactly when d = d0 * 2^k divides x, d0 odd and inv its inverse mod
// 2^64 (their section 9). tvt_ult meets lim < ror(u, k) with u linear:
// inv is u's leading coefficient (odd), d0 its inverse (Newton, checked
// by inv * d0 == 1), x = d0 * u (so x * inv == u exactly), and the
// rewrite needs lim == (2^64 - 1) / d with d = d0 << k not wrapping; it
// gives "not (x - d * UDIV(x, d) == 0)", the source's x % d != 0.

const TVI_NOM = 18446744073709551615;

// (hi, lo) of M * d where M is m (slow 0) or 2^64 + m (slow 1): hi in
// tvi_h, lo returned.
var tvi_h: u64;
fn tvi_mul128(m: u64, slow: u64, d: u64) -> u64 {
    let h = mulhi(m, d);
    if slow != 0 {
        h = wadd(h, d);
    }
    tvi_h = h;
    return wmul(m, d);
}

// The divisor d (1 <= d < 2^63) that magic M (m, or 2^64 + m when slow)
// with total shift L stands for: 2^(64+L) <= M * d <= 2^(64+L) + 2^L
// checked exactly; 0 when none.
fn tvi_magic_d(m: u64, slow: u64, l: u64) -> u64 {
    if l > 62 || l == 0 {
        return 0;
    }
    let p = 1 << l;
    // the least d with hi(M * d) >= 2^L (hi grows with d; d < 2^63 keeps
    // hi + d below 2^64)
    let lo = 1;
    let hi = 0x7fffffffffffffff;
    tvi_mul128(m, slow, hi);
    if tvi_h < p {
        return 0;
    }
    let q = 0;
    while lo < hi && q < 70 fuel 70 {
        let mid = wadd(lo, wsub(hi, lo) >> 1);
        tvi_mul128(m, slow, mid);
        if tvi_h >= p {
            hi = mid;
        } else {
            lo = wadd(mid, 1);
        }
        q = q + 1;
    }
    let d = lo;
    let w = tvi_mul128(m, slow, d);
    // M * d - 2^(64+L) in [0, 2^L]: the high word exactly 2^L, the low
    // at most 2^L
    if tvi_h != p || w > p {
        return 0;
    }
    return d;
}

// The magic division shapes as tvt_shr(a, s) meets them: UDIV(x, d), or
// TVI_NOM when a >> s is not one.
fn tvi_shr_magic(a: u64, s: u64) -> u64 {
    if s == 0 || s > 63 {
        return TVI_NOM;
    }
    let ka = tvt_kind(a);
    if ka == TVK_MULHI {
        // mulhi(x, m) >> s
        let x = tvt_ta(a);
        let mk = tvt_tb(a);
        if tvt_isk(x) {
            x = tvt_tb(a);
            mk = tvt_ta(a);
        }
        if tvt_isk(mk) == 0 || tvt_isk(x) {
            return TVI_NOM;
        }
        let d = tvi_magic_d(tvt_kval(mk), 0, s);
        if d < 3 || (d & (d - 1)) == 0 {
            return TVI_NOM;
        }
        return tvt_node(TVK_UDIV, x, tvt_k(d), 0);
    }
    if ka != TVK_LIN || s > 61 {
        return TVI_NOM;
    }
    // u + t with u = (x - t) >> 1, t = mulhi(x, m): two atoms, both of
    // coefficient 1, no constant
    let r = tvt_tc(a);
    if tvt_ta(a) != 1 || tvt_kind(r) != TVK_LIN || tvt_ta(r) != 1 || tvt_kind(tvt_tc(r)) != TVK_CONST || tvt_kval(tvt_tc(r)) != 0 {
        return TVI_NOM;
    }
    let u = tvt_tb(a);
    let t = tvt_tb(r);
    if tvt_kind(u) == TVK_MULHI {
        let w = u;
        u = t;
        t = w;
    }
    if tvt_kind(t) != TVK_MULHI || tvt_kind(u) != TVK_SHR || tvt_tb(u) != tvt_k(1) {
        return TVI_NOM;
    }
    let x = tvt_ta(t);
    let mk = tvt_tb(t);
    if tvt_isk(x) {
        x = tvt_tb(t);
        mk = tvt_ta(t);
    }
    if tvt_isk(mk) == 0 || tvt_isk(x) {
        return TVI_NOM;
    }
    if tvt_ta(u) != tvt_sub(x, t) {
        return TVI_NOM;
    }
    let d = tvi_magic_d(tvt_kval(mk), 1, s + 1);
    if d < 3 || (d & (d - 1)) == 0 {
        return TVI_NOM;
    }
    return tvt_node(TVK_UDIV, x, tvt_k(d), 0);
}

// lim < b with b = ror(u, k) (ROTL(u, 64 - k)) or u (k = 0), u linear:
// the predicate "d does not divide x" (see above), else TVI_NOM.
fn tvi_divtest(b: u64, lim: u64) -> u64 {
    let u = b;
    let k = 0;
    if tvt_kind(b) == TVK_ROTL {
        let r = tvt_tb(b);
        if tvt_isk(r) == 0 {
            return TVI_NOM;
        }
        k = (64 - (tvt_kval(r) & 63)) & 63;
        u = tvt_ta(b);
    }
    if tvt_kind(u) != TVK_LIN || k > 62 {
        return TVI_NOM;
    }
    // inv is not in u by itself: u = inv * x, so each coefficient of u is
    // inv times x's. Try each coefficient c of u and -c as inv (x's
    // coefficient 1 or -1 there, as in a - b or b - a): any odd inv whose
    // d = inv^-1 << k fits and gives lim makes the rewrite an identity, so
    // the choice only decides whether x meets the source's term.
    let w = u;
    let q = 0;
    while tvt_kind(w) == TVK_LIN && q < 128 fuel 128 {
        let c = tvt_ta(w);
        if (q & 1) == 1 {
            c = wsub(0, c);
            w = tvt_tc(w);
        }
        q = q + 1;
        let dv = tvi_divtest1(u, k, lim, c);
        if dv != TVI_NOM {
            return dv;
        }
    }
    // x's coefficients may all share d0's factors (x = 96 * i: u = 32 * i):
    // then the divisors lim stands for, floor((2^64 - 1) / d) == lim, d =
    // d0 << k, each with inv = d0^-1 (the identity holds for every one).
    // Only past a rotation (an even d): a plain lim < u is also true of
    // some odd d, but it is most often the source's own comparison, which
    // must stay as it is to meet x86's.
    if k == 0 || lim == 0 || lim >= TVT_MAXK {
        return TVI_NOM;
    }
    let dlo = wadd(TVT_MAXK / (lim + 1), 1);
    let dhi = TVT_MAXK / lim;
    let d = dlo;
    let n = 0;
    while d <= dhi && n < 64 fuel 64 {
        let d0 = d >> k;
        if (d0 << k) == d && (d0 & 1) == 1 {
            let inv = d0;
            let i = 0;
            while i < 6 fuel 6 {
                inv = wmul(inv, wsub(2, wmul(d0, inv)));
                i = i + 1;
            }
            let dv = tvi_divtest1(u, k, lim, inv);
            if dv != TVI_NOM {
                return dv;
            }
        }
        d = wadd(d, 1);
        n = n + 1;
    }
    return TVI_NOM;
}

// tvi_divtest with inv as given: "d does not divide d0 * u", else TVI_NOM.
fn tvi_divtest1(u: u64, k: u64, lim: u64, inv: u64) -> u64 {
    if (inv & 1) == 0 || inv == 1 || k > 62 {
        return TVI_NOM;
    }
    // d0 = inv^-1 mod 2^64 (each Newton step doubles the correct bits)
    let d0 = inv;
    let i = 0;
    while i < 6 fuel 6 {
        d0 = wmul(d0, wsub(2, wmul(inv, d0)));
        i = i + 1;
    }
    if wmul(inv, d0) != 1 {
        return TVI_NOM;
    }
    let d = d0 << k;
    if (d >> k) != d0 || d < 3 || d >= 0x8000000000000000 || (d & (d - 1)) == 0 {
        return TVI_NOM;
    }
    if lim != TVT_MAXK / d {
        return TVI_NOM;
    }
    let x = tvt_scale(u, d0);
    return tvt_ne(tvt_urem(x, tvt_k(d)), tvt_k(0));
}

// ---- system intrinsics, the runtime routines and call2 ----
//
// Each is one ordered effect (TVE_SYS) with its argument terms and a fresh
// result CALLRES(n): the next memory epoch starts after it, as after an
// opaque call. A syscall's number is its nr term; the runtime routines
// (gen.tl gen_runtime: l_arena, l_mmap, l_argv) and call2 get the marker
// numbers below, which no syscall number reaches. Their own checks (the
// arena's overflow and limit, mmap's failure, argv's index and length)
// are inside the routines and are part of the effect on both sides;
// read, write and argv's buffer checks are inline (asm_sys_rw), on both
// sides. tvc_effeq compares a syscall's arguments up to the source's
// count: the x86 side passes all six argument registers, a read or write
// three (what the kernel reads for it).

const TVI_RT_ARENA = 4294967297;
const TVI_RT_MMAP = 4294967298;
const TVI_RT_ARGV = 4294967299;
const TVI_RT_CALL2 = 4294967300;

var tvi_res: u64;
var tvi_av: [u64; 8];
var tvi_bufn: u64;      // the buffer argument's length (bytes)
var tvi_bufa: u64;      // and address

// The arguments of an intrinsic (after its "("): n of them into tvi_av,
// argument bp (n when none) a u8 global array (its address and length into
// tvi_bufa, tvi_bufn; its slot gets the address). 1 when they parsed.
@rec(TVS_DEP) fn tvi_sargs(dep: u64, n: u64, bp: u64) -> u64 {
    if dep == 0 || n > 8 {
        tvs_stop(TSR_DEEP);
        return 0;
    }
    let k = 0;
    while k < n && k < 8 fuel 8 {
        if k > 0 && tvs_wantp(P_COMMA) == 0 {
            return 0;
        }
        if k == bp {
            let t = tvs_tp;
            let s = tvs_val(t);
            if tvs_kind(t) != TK_IDENT || s >= SYM_CAP || gv_def[s] == 0 {
                tvs_stop(TSR_INTR);
                return 0;
            }
            let ty = gv_ty[s];
            if ty >= MAX_TY || ty_kind[ty] != TYK_ARR {
                tvs_stop(TSR_INTR);
                return 0;
            }
            let ea = ty_a[ty];
            if ea >= MAX_TY || ty_kind[ea] != TYK_U8 {
                tvs_stop(TSR_INTR);
                return 0;
            }
            tvi_bufa = gv_addr[s];
            tvi_bufn = ty_b[ty];
            tvi_av[k] = tvt_k(gv_addr[s]);
            tvs_adv();
        } else {
            let v = tvs_expr(dep - 1, 1);
            if tvs_st != 0 {
                return 0;
            }
            tvi_av[k] = v;
        }
        k = k + 1;
    }
    if tvs_wantp(P_RP) == 0 {
        return 0;
    }
    return 1;
}

// The effect of a syscall or runtime routine nr with arguments
// tvi_av[0..n) on the source side.
fn tvi_seff(nr: u64, n: u64) -> u64 {
    let k = 0;
    while k < n && k < 8 fuel 8 {
        tvc_arg(TVC_SRC, tvi_av[k]);
        k = k + 1;
    }
    return tvc_eff_sys(TVC_SRC, nr);
}

// read, write, argv's buffer checks: off + len carries, or passes the
// buffer's end, traps (asm_sys_rw); 1 when the path traps.
fn tvi_sbuf(off: u64, len: u64) -> u64 {
    if tvs_trap(tvt_cadd(off, len), MAX_TOK) {
        return 1;
    }
    if tvs_trap(tvt_ult(tvt_k(tvi_bufn), tvt_add(off, len)), MAX_TOK) {
        return 1;
    }
    return 0;
}

// A system intrinsic, call2 or prefetch s at its "(" + 1 (lp the "("):
// 1 when s is one (its value in tvi_res, or tvs_st set), else 0.
@rec(TVS_DEP) fn tvi_src(dep: u64, s: u64, lp: u64) -> u64 {
    if dep == 0 {
        tvs_stop(TSR_DEEP);
        return 1;
    }
    tvi_res = tvt_k(0);
    if s == S_SYSCALL6 {
        if tvi_sargs(dep - 1, 7, 8) == 0 {
            return 1;
        }
        let nr = tvi_av[0];
        if tvt_isk(nr) && tvt_kval(nr) == 60 {
            tvs_st = 1;
            tvc_out(TVC_SRC, TVO_EXIT, tvi_av[1]);
            return 1;
        }
        let k = 0;
        while k < 6 fuel 6 {
            tvc_arg(TVC_SRC, tvi_av[k + 1]);
            k = k + 1;
        }
        tvi_res = tvc_eff_sys(TVC_SRC, nr);
        return 1;
    }
    if s == S_READ || s == S_WRITE || s == S_ARGV {
        // (fd or i, buf, off, len): the kernel's or l_argv's (fd, buf +
        // off, len)
        if tvi_sargs(dep - 1, 4, 1) == 0 {
            return 1;
        }
        let off = tvi_av[2];
        let len = tvi_av[3];
        if tvi_sbuf(off, len) {
            return 1;
        }
        tvi_av[1] = tvt_add(tvt_k(tvi_bufa), off);
        tvi_av[2] = len;
        let nr = tvt_k(0);
        if s == S_WRITE {
            nr = tvt_k(1);
        } else if s == S_ARGV {
            nr = tvt_k(TVI_RT_ARGV);
        }
        tvi_res = tvi_seff(nr, 3);
        return 1;
    }
    if s == S_MPROTECT {
        if tvi_sargs(dep - 1, 3, 8) == 0 {
            return 1;
        }
        let r = tvi_seff(tvt_k(10), 3);
        // a negative result traps (js)
        if tvs_trap(tvt_ult(tvt_k(0x7fffffffffffffff), r), MAX_TOK) {
            return 1;
        }
        tvi_res = r;
        return 1;
    }
    if s == S_CALL2 {
        if tvi_sargs(dep - 1, 3, 8) == 0 {
            return 1;
        }
        tvi_res = tvi_seff(tvt_k(TVI_RT_CALL2), 3);
        return 1;
    }
    if s == S_ARENA || s == S_MMAP {
        if tvi_sargs(dep - 1, 1, 8) == 0 {
            return 1;
        }
        let nr = TVI_RT_ARENA;
        if s == S_MMAP {
            nr = TVI_RT_MMAP;
        }
        tvi_res = tvi_seff(tvt_k(nr), 1);
        return 1;
    }
    if s == S_ARGC {
        if tvi_sargs(dep - 1, 0, 8) == 0 {
            return 1;
        }
        // the entry rsp _start keeps at rt_vars + 16, and argc at it
        let sp = tvc_load(TVC_SRC, tvt_k(wadd(rt_vars, 16)), 8);
        tvi_res = tvc_load(TVC_SRC, sp, 8);
        return 1;
    }
    if s == S_PREFETCH {
        // a hint: no effect, no fault, the value 0
        if tvi_sargs(dep - 1, 1, 8) == 0 {
            return 1;
        }
        return 1;
    }
    return 0;
}


// ---- the x86 side of the system intrinsics ----

// Havoc register r (a register the operation clobbers).
fn tvi_hv(r: u64) -> u64 {
    return tvx86_sreg(r, tvc_havoc(TVC_X86));
}

// syscall with number nr (not exit): the six argument registers rdi, rsi,
// rdx, r10, r8, r9; rax its result; rcx and r11 clobbered (the kernel's
// return address and flags); the flags kept.
fn tvi_x86_sys(nr: u64) -> u64 {
    tvc_arg(TVC_X86, tvx86_greg(7, 8));
    tvc_arg(TVC_X86, tvx86_greg(6, 8));
    tvc_arg(TVC_X86, tvx86_greg(2, 8));
    tvc_arg(TVC_X86, tvx86_greg(10, 8));
    tvc_arg(TVC_X86, tvx86_greg(8, 8));
    tvc_arg(TVC_X86, tvx86_greg(9, 8));
    let res = tvc_eff_sys(TVC_X86, nr);
    tvx86_sreg(0, res);
    tvi_hv(1);
    tvi_hv(11);
    return 0;
}

// A call to code offset t that is no function: one of the runtime
// routines (arena_alloc and mmap take rax; argv rdi, rsi, rdx), an effect
// whose result is rax, every register the routine or its syscalls write
// clobbered (rcx, rdx, rsi, rdi, r8-r11; the caller's rc_save_vol pops
// put r8-r11 back), the flags undefined; else a skip.
fn tvi_x86_rt(t: u64) -> u64 {
    let nr = 0;
    if t == tvx86_lpos(l_arena) {
        nr = TVI_RT_ARENA;
    } else if t == tvx86_lpos(l_mmap) {
        nr = TVI_RT_MMAP;
    } else if t == tvx86_lpos(l_argv) {
        nr = TVI_RT_ARGV;
    } else {
        return tvx86_skip(TVX86_R_RTCALL);
    }
    if nr == TVI_RT_ARGV {
        tvc_arg(TVC_X86, tvx86_greg(7, 8));
        tvc_arg(TVC_X86, tvx86_greg(6, 8));
        tvc_arg(TVC_X86, tvx86_greg(2, 8));
    } else {
        tvc_arg(TVC_X86, tvx86_greg(0, 8));
    }
    let res = tvc_eff_sys(TVC_X86, tvt_k(nr));
    tvx86_sreg(0, res);
    tvi_hv(1);
    tvi_hv(2);
    tvi_hv(6);
    tvi_hv(7);
    tvi_hv(8);
    tvi_hv(9);
    tvi_hv(10);
    tvi_hv(11);
    tvx86_setf(TVX86_F_UNDEF, 0, 0, 0, 8);
    tvx86_fcfk = 2;
    return 0;
}

// call2's call (gen.tl kind 5): at pc, mov rdx, rsp; and rsp, -16; push
// rdx; push rdx; call rax; pop rsp. The foreign function rax gets rdi,
// rsi; rsp comes back as it was (pop rsp of the saved copy); every other
// register but rbp is clobbered (the caller pushed rbx, r12-r15 and r8-r11
// before and pops them after). 1 when the bytes are this sequence (it ran:
// tvx86_next is past it), else 0.
fn tvi_x86_call2(pc: u64) -> u64 {
    // the 12 bytes, little-endian: 48 89 e2 48 83 e4 f0 52 | 52 ff d0 5c
    let w0 = 0;
    let w1 = 0;
    let i = 0;
    while i < 8 fuel 8 {
        w0 = w0 | (tvx86_byte(wadd(pc, i)) << (8 * i));
        if i < 4 {
            w1 = w1 | (tvx86_byte(wadd(pc, i + 8)) << (8 * i));
        }
        i = i + 1;
    }
    tvx86_bad = 0;
    if w0 != 0x52f0e48348e28948 || w1 != 0x5cd0ff52 {
        return 0;
    }
    if tvx86_rs[4] == 0 {
        tvx86_skip(TVX86_R_STACK);
        return 1;
    }
    tvc_arg(TVC_X86, tvx86_greg(0, 8));
    tvc_arg(TVC_X86, tvx86_greg(7, 8));
    tvc_arg(TVC_X86, tvx86_greg(6, 8));
    let res = tvc_eff_sys(TVC_X86, tvt_k(TVI_RT_CALL2));
    let r = 0;
    while r < 16 fuel 16 {
        if r != 4 && r != 5 {
            tvi_hv(r);
        }
        r = r + 1;
    }
    tvx86_sreg(0, res);
    tvx86_setf(TVX86_F_UNDEF, 0, 0, 0, 8);
    tvx86_fcfk = 2;
    tvx86_next = wadd(pc, 12);
    return 1;
}

