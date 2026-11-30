// Generator modes of the tl0 DST, chosen by its optional fourth argument.
// Mode 0 is tests/dst.rs's stream (interesting() and address() in
// dst/main.tl, unchanged). The others widen what native code is tried on:
//
//   1 extreme  values of tests/fuzz_native.rs (lane native-fuzz): extreme()
//              (zero, one, max_u128 and max_u128-1, a high limb alone, max,
//              max-1, 1<<k in limb 1..3) and near() of an existing cell
//              (equal, one off, or off by one in a single higher limb);
//   2 steer    tests/dst.rs's steer (lane tip20-3-dst): each address, three
//              times in four, one that passes every require naming it, and
//              each u256 bounded by a require, five times in eight, at or
//              around its bound (cell, cell+1, ...), read from parse.tl's
//              require atoms and evaluated with interp.tl's eval;
//   3 mix      a per-argument mix of 0 and 1, steered half the time;
//   4 cover    tests/native_cover.rs: its value() distribution, the address
//              pool [7, 8, 9, MAX_ADDRESS], seeds 0xc0de0000 + seed, and its
//              non-vacuity check at the end (every op succeeded somewhere;
//              the number of distinct (op, error) reverts, which must be 13
//              for tests/cover.tl). Mode 4 checks tests/cover.tl only:
//              any other program fails the non-vacuity check (an op with no
//              require has no revert to see, so the count is not 13) and
//              exits 1 by design. Fuzzing uses modes 0 to 3.
//
// Needs rt.tl, u256.tl, num.tl, parse.tl, interp.tl, dst/rng.tl,
// dst/store.tl and dst/native_g0.tl; build before dst/main.tl.

const M_LO = 65591;
const M_HI = 65592;
const M_T = 65593;
const M_V = 65594;
const M_L = 65595;
const M_R = 65596;

var dst_mode: u64;
var md_pool_n: u64;
@range(1) var md_seen: [u64; 16384];
var md_keep: [u64; MAX_PARAMS];
var md_good: [u64; DST_POOL];
var md_op: u64;
var md_bq: u64;
var md_bup: u64;
var md_bstrict: u64;
var md_be: u64;
var md_words: [u8; 64] = "mode  distinct reverts  never ok ";

// After pool_init: check the mode and, in mode 4, take native_cover's pool
// (the last two entries are never drawn there; they only keep the store's
// pool distinct).
fn mode_init() -> u64 {
    if dst_mode > 5 {
        rt_fatal(2);
    }
    if dst_mode == 5 {
        s2_init();
    }
    md_pool_n = DST_ADDRS;
    if dst_mode == 4 {
        u_set(SL_POOL, 7, 0, 0, 0);
        u_set(SL_POOL + 1, 8, 0, 0, 0);
        u_set(SL_POOL + 2, 9, 0, 0, 0);
        u_set(SL_POOL + 3, U64_MAX, U64_MAX, 4294967295, 0);
        u_set(SL_POOL + 4, 0, 0, 0, 0);
        u_set(SL_POOL + 5, 1, 0, 0, 0);
        md_pool_n = 4;
    }
    return 0;
}

fn mode_seed(s: u64) -> u64 {
    if dst_mode == 4 {
        if s > 18446744073709551615 - 0xc0de0000 {
            rt_fatal(2);
        }
        return 0xc0de0000 + s;
    }
    return s;
}

// Whether a map of the program takes u128 keys.
@total fn dst_k128() -> u64 {
    let i = 0;
    while i < n_states && i < MAX_STATES fuel MAX_STATES {
        if st_kind[i] != 0 && (st_k0ty[i] == 4 || (st_kind[i] == 2 && st_k1ty[i] == 4)) {
            return 1;
        }
        i = i + 1;
    }
    return 0;
}

// The type of parameter j of the op whose parameters start at p0. In a
// program with u128 keys a u128 parameter is drawn as a u64 one, a pool
// entry (the native store keys its cells by pool index).
fn dst_pa_ty(p0: u64, j: u64) -> u64 {
    if p0 >= MAX_ALL_PARAMS || j >= MAX_ALL_PARAMS {
        rt_fatal(2);
    }
    let q = p0 + j;
    if q >= MAX_ALL_PARAMS {
        rt_fatal(2);
    }
    if pa_ty[q] == 4 && dst_k128() {
        return 2;
    }
    return pa_ty[q];
}

// A revert of op with 1-based error index got.
fn md_note(op: u64, got: u64) -> u64 {
    if op >= 16384 / DST_MAX_ERRS {
        rt_fatal(2);
    }
    if op >= 16384 / DST_MAX_ERRS {
        rt_fatal(2);
    }
    if got == 0 || got > DST_MAX_ERRS {
        rt_fatal(2);
    }
    md_seen[op * DST_MAX_ERRS + got - 1] = 1;
    return 0;
}

// Limb slot SL_EXIST = a random cell, keyed by its kind (a scalar at
// (0, 0), a map[address] at (k0, 0)).
fn md_exist() -> u64 {
    let v = rng_below(n_states);
    let ra = rng_below(md_pool_n);
    let rb = rng_below(md_pool_n);
    if ra > U64_MAX - SL_POOL || rb > U64_MAX - SL_POOL {
        rt_fatal(2);
    }
    let a = SL_POOL + ra;
    let b = SL_POOL + rb;
    if v >= MAX_STATES {
        rt_fatal(2);
    }
    if st_kind[v] == 0 {
        a = IS_ZERO;
    }
    if st_kind[v] != 2 {
        b = IS_ZERO;
    }
    st_get(SL_EXIST, v, a, b);
    return 0;
}

// extreme() of tests/fuzz_native.rs into slot d.
fn md_extreme(d: u64) -> u64 {
    let c = rng_below(14);
    if c == 0 {
        u_zero(d);
    } else if c == 1 {
        u_set(d, 1, 0, 0, 0);
    } else if c == 2 {
        u_set(d, 2, 0, 0, 0);
    } else if c == 3 {
        u_set(d, U64_MAX, U64_MAX, 0, 0);
    } else if c == 4 {
        u_set(d, U64_MAX - 1, U64_MAX, 0, 0);
    } else if c == 5 {
        let k = rng_below(3);
        if k >= 3 {
            rt_fatal(2);
        }
        u_zero(d);
        if d >= U_LIMBS / 4 {
            rt_fatal(2);
        }
        if d >= U_LIMBS / 4 {
            rt_fatal(2);
        }
        limb[d * 4 + 1 + k] = 1;
    } else if c == 6 {
        u_set(d, U64_MAX, U64_MAX, U64_MAX, U64_MAX);
    } else if c == 7 {
        u_set(d, U64_MAX - 1, U64_MAX, U64_MAX, U64_MAX);
    } else if c == 8 {
        u_set(d, rng_next() % 1000, 0, 0, 0);
    } else if c == 9 {
        u_set(d, rng_next(), 0, 0, 0);
    } else if c == 10 {
        rng_u128(d);
    } else if c == 11 {
        rng_u256(d);
    } else if c == 12 {
        u_set(d, U64_MAX, 0, 0, 0);
    } else {
        // Limb boundaries: a carry or borrow across limbs 0/1, 1/2, 2/3.
        let k = rng_below(3);
        let s = rng_below(64);
        if k >= 3 || s >= 64 {
            rt_fatal(2);
        }
        u_zero(d);
        if d >= U_LIMBS / 4 {
            rt_fatal(2);
        }
        if d >= U_LIMBS / 4 {
            rt_fatal(2);
        }
        limb[d * 4 + 1 + k] = 1 << s;
    }
    return 0;
}

// near() of tests/fuzz_native.rs: slot d = v, v +- 1, or v +- 1 in one
// higher limb only (v unchanged where that over- or underflows).
fn md_near(d: u64, v: u64) -> u64 {
    let c = rng_below(8);
    u_zero(M_T);
    if c <= 1 {
        limb[M_T * 4] = 1;
    } else if c <= 3 {
        let r = rng_below(3);
        if r >= 3 {
            rt_fatal(2);
        }
        limb[M_T * 4 + 1 + r] = 1;
    } else {
        u_copy(d, v);
        return 0;
    }
    let w = 0;
    if rng_bool() {
        w = u_add(d, v, M_T);
    } else {
        w = u_sub(d, v, M_T);
    }
    if w {
        u_copy(d, v);
    }
    return 0;
}

// value() of tests/native_cover.rs into slot d: lo is state 4, hi state 3.
fn md_cover_value(d: u64) -> u64 {
    u_zero(M_LO);
    u_zero(M_HI);
    if n_states > 4 {
        st_get(M_LO, 4, IS_ZERO, IS_ZERO);
        st_get(M_HI, 3, IS_ZERO, IS_ZERO);
    }
    let c = rng_below(14);
    if c == 0 {
        u_zero(d);
    } else if c == 1 {
        u_set(d, rng_below(8), 0, 0, 0);
    } else if c == 2 {
        u_set(d, rng_below(120), 0, 0, 0);
    } else if c == 3 {
        u_set(d, rng_below(6000), 0, 0, 0);
    } else if c == 4 {
        let r = rng_below(10);
        if r >= 10 {
            rt_fatal(2);
        }
        u_set(d, 995 + r, 0, 0, 0);
    } else if c == 5 {
        let r = rng_below(10);
        if r >= 10 {
            rt_fatal(2);
        }
        u_set(d, 4995 + r, 0, 0, 0);
    } else if c == 6 {
        u_copy(d, M_LO);
    } else if c == 7 {
        u_copy(d, M_HI);
    } else if c == 8 {
        u_set(M_T, rng_below(3), 0, 0, 0);
        u_add(d, M_LO, M_T);
    } else if c == 9 {
        u_set(d, U64_MAX, U64_MAX, 0, 0);
    } else if c == 10 {
        u_set(d, U64_MAX, U64_MAX, U64_MAX, U64_MAX);
    } else if c == 11 {
        rng_u256(d);
    } else if c == 12 {
        rng_u128(d);
    } else {
        let r = rng_below(5);
        if r >= 5 {
            rt_fatal(2);
        }
        u_set(d, 1000000 + r - 2, 0, 0, 0);
    }
    return 0;
}

// One u256 argument into slot d for modes 1..4.
fn md_value(d: u64) -> u64 {
    if dst_mode == 4 {
        return md_cover_value(d);
    }
    if dst_mode == 2 {
        return interesting(d);
    }
    let c = 0;
    if dst_mode == 1 {
        let r = rng_below(2);
        if r >= 2 {
            rt_fatal(2);
        }
        c = 1 + r;
    } else {
        c = rng_below(3);
    }
    if c == 0 {
        interesting(d);
    } else if c == 1 {
        md_extreme(d);
    } else {
        md_exist();
        md_near(d, SL_EXIST);
    }
    return 0;
}

// ---- steering from the requires (tests/dst.rs steer) ----

fn md_expr_local(id: u64) -> u64 {
    return md_expr_local_d(ASM_MAX_DEPTH, id);
}

// md_expr_local with a depth budget dep, which the call-depth trap (ASM_MAX_DEPTH frames) bounds anyway.
@rec(ASM_MAX_DEPTH) fn md_expr_local_d(dep: u64, id: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    if id >= MAX_EXPRS {
        rt_fatal(2);
    }
    let k = ek[id];
    if k == 2 {
        return 1;
    }
    if k == 5 || k == 6 {
        return md_expr_local_d(dep - 1, e_a[id]) || md_expr_local_d(dep - 1, e_b[id]);
    }
    return 0;
}

// KeyRef k names parameter p: the parameter itself or a cell keyed by it.
@total fn md_key_mentions(k: u64, p: u64) -> u64 {
    if k < KEY_CONST {
        return k == p;
    }
    if k >= KEY_CELL {
        return ((k - KEY_CELL) & 7) == p;
    }
    return 0;
}

fn md_expr_mentions(id: u64, p: u64) -> u64 {
    return md_expr_mentions_d(ASM_MAX_DEPTH, id, p);
}

// md_expr_mentions with a depth budget dep, which the call-depth trap (ASM_MAX_DEPTH frames) bounds anyway.
@rec(ASM_MAX_DEPTH) fn md_expr_mentions_d(dep: u64, id: u64, p: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    if id >= MAX_EXPRS {
        rt_fatal(2);
    }
    let k = ek[id];
    if k == 1 {
        return e_a[id] == p;
    }
    if k == 4 {
        return md_key_mentions(e_b[id], p) || md_key_mentions(e_c[id], p);
    }
    if k == 5 || k == 6 {
        return md_expr_mentions_d(dep - 1, e_a[id], p) || md_expr_mentions_d(dep - 1, e_b[id], p);
    }
    return 0;
}

fn md_atom_mentions(a: u64, p: u64) -> u64 {
    if a >= MAX_ATOMS {
        rt_fatal(2);
    }
    if ak[a] == 1 {
        return a_y[a] == p || a_z[a] == p;
    }
    return md_expr_mentions(a_y[a], p) || md_expr_mentions(a_z[a], p);
}

fn md_req_mentions(s: u64, p: u64) -> u64 {
    if s >= MAX_STMTS {
        rt_fatal(2);
    }
    let k = s_a[s];
    let sb = s_b[s];
    if k > MAX_ATOMS || sb > MAX_ATOMS {
        rt_fatal(2);
    }
    let e = k + sb;
    if e > MAX_ATOMS {
        rt_fatal(2);
    }
    while k < e fuel MAX_ATOMS {
        if md_atom_mentions(k, p) {
            return 1;
        }
        k = k + 1;
    }
    return 0;
}

@total fn md_sync_args(op: u64) -> u64 {
    let j = 0;
    if op >= MAX_OPS {
        rt_fatal(2);
    }
    let np = op_np[op];
    if np > MAX_PARAMS {
        rt_fatal(2);
    }
    while j < np fuel MAX_PARAMS {
        u_copy(IS_ARG + j, SL_ARG0 + j);
        j = j + 1;
    }
    return 0;
}

// Slot d = expression id over the interpreter's state and the arguments
// (IS_ARG, see md_sync_args); 0 where it cannot be known before the op
// runs (a let) or faults.
fn md_eval(id: u64, d: u64) -> u64 {
    if md_expr_local(id) {
        return 0;
    }
    vs_n = 0;
    stop = STOP_NONE;
    it_eval(id);
    if stop != STOP_NONE {
        stop = STOP_NONE;
        vs_n = 0;
        return 0;
    }
    pop(d);
    return 1;
}

// A bound on a u256 parameter (md_bq, upper md_bup, strict md_bstrict, the
// other side md_be): amount <= balance[from] is an upper bound.
fn md_bound(a: u64) -> u64 {
    if a >= MAX_ATOMS {
        rt_fatal(2);
    }
    if ak[a] != 0 {
        return 0;
    }
    let c = a_x[a];
    if c > 3 {
        return 0;
    }
    if a >= MAX_ATOMS {
        rt_fatal(2);
    }
    let ay = a_y[a];
    if ay < MAX_EXPRS && ek[ay] == 1 && dst_pa_ty(op_p0[md_op], e_a[ay]) == 1 {
        if a >= MAX_ATOMS {
            rt_fatal(2);
        }
        md_bq = e_a[ay];
        md_be = a_z[a];
        md_bup = c <= 1;
        md_bstrict = c == 1 || c == 3;
        return 1;
    }
    if a >= MAX_ATOMS {
        rt_fatal(2);
    }
    let az = a_z[a];
    if az < MAX_EXPRS && ek[az] == 1 && dst_pa_ty(op_p0[md_op], e_a[az]) == 1 {
        if a >= MAX_ATOMS {
            rt_fatal(2);
        }
        md_bq = e_a[az];
        md_be = a_y[a];
        md_bup = c >= 2;
        md_bstrict = c == 1 || c == 3;
        return 1;
    }
    return 0;
}

// Whether require s passes, reading a bound on a u256 argument as "there
// is room" (its upper side is nonzero).
fn md_passes(s: u64) -> u64 {
    if s >= MAX_STMTS {
        rt_fatal(2);
    }
    let k = s_a[s];
    let sb = s_b[s];
    if k > MAX_ATOMS || sb > MAX_ATOMS {
        rt_fatal(2);
    }
    let e = k + sb;
    if e > MAX_ATOMS {
        rt_fatal(2);
    }
    while k < e fuel MAX_ATOMS {
        if md_bound(k) {
            if md_bup {
                if !md_eval(md_be, M_V) {
                    return 0;
                }
                if u_is_zero(M_V) {
                    return 0;
                }
            }
        } else if ak[k] == 1 {
            let ay = a_y[k];
            let az = a_z[k];
            if ay >= U_POOL - IS_ARG || az >= U_POOL - IS_ARG {
                rt_fatal(2);
            }
            if (u_cmp(IS_ARG + ay, IS_ARG + az) == 1) != a_x[k] {
                return 0;
            }
        } else {
            if !md_eval(a_y[k], M_L) {
                return 0;
            }
            if !md_eval(a_z[k], M_R) {
                return 0;
            }
            if !holds(a_x[k], u_cmp(M_L, M_R)) {
                return 0;
            }
        }
        k = k + 1;
    }
    return 1;
}

// Every top-level require of op naming parameter p passes; 2 when none
// names it.
fn md_all_pass(op: u64, p: u64) -> u64 {
    if op >= MAX_OPS {
        rt_fatal(2);
    }
    let s = op_body[op];
    let named = 0;
    let sfu = 0;
    while s < MAX_STMTS && sfu < MAX_STMTS fuel MAX_STMTS {
        sfu = sfu + 1;
        if s >= MAX_STMTS {
            rt_fatal(2);
        }
        if sk[s] == 0 && md_req_mentions(s, p) {
            named = 1;
            if !md_passes(s) {
                return 0;
            }
        }
        if s >= MAX_STMTS {
            rt_fatal(2);
        }
        s = s_next[s];
    }
    if !named {
        return 2;
    }
    return 1;
}

@total fn md_set_addr(op: u64, p: u64, x: u64) -> u64 {
    if p >= MAX_PARAMS {
        rt_fatal(2);
    }
    if x >= U_POOL - SL_POOL {
        rt_fatal(2);
    }
    dst_argi[p] = x;
    u_copy(SL_ARG0 + p, SL_POOL + x);
    u_copy(IS_ARG + p, SL_POOL + x);
    return 0;
}

// Slot d = a & b, and half of a.
@total fn md_and(d: u64, a: u64, b: u64) -> u64 {
    let i = 0;
    while i < 4 fuel 4 {
        if a >= U_LIMBS / 4 || b >= U_LIMBS / 4 || d >= U_LIMBS / 4 {
            rt_fatal(2);
        }
        limb[d * 4 + i] = limb[a * 4 + i] & limb[b * 4 + i];
        i = i + 1;
    }
    return 0;
}

fn md_half(d: u64, a: u64) -> u64 {
    let i = 0;
    while i < 4 fuel 4 {
        let hi = 0;
        if i < 3 {
            hi = limb[a * 4 + i + 1] << 63;
        }
        if a >= U_LIMBS / 4 || d >= U_LIMBS / 4 {
            rt_fatal(2);
        }
        limb[d * 4 + i] = (limb[a * 4 + i] >> 1) | hi;
        i = i + 1;
    }
    return 0;
}

// u256 parameter q at or around its bounds.
fn md_steer_amount(op: u64, q: u64) -> u64 {
    let has_lo = 0;
    let has_hi = 0;
    if op >= MAX_OPS {
        rt_fatal(2);
    }
    let s = op_body[op];
    let sfu = 0;
    while s < MAX_STMTS && sfu < MAX_STMTS fuel MAX_STMTS {
        sfu = sfu + 1;
        if s >= MAX_STMTS {
            rt_fatal(2);
        }
        if sk[s] == 0 {
            if s >= MAX_STMTS {
                rt_fatal(2);
            }
            let k = s_a[s];
            if s >= MAX_STMTS {
                rt_fatal(2);
            }
            let kb = s_b[s];
            let ke = MAX_ATOMS;
            if k < MAX_ATOMS && kb < MAX_ATOMS - k {
                ke = k + kb;
            }
            while k < ke && k < MAX_ATOMS fuel MAX_ATOMS {
                if md_bound(k) && md_bq == q && md_eval(md_be, M_V) {
                    u_set(M_T, 1, 0, 0, 0);
                    if md_bup {
                        if md_bstrict {
                            u_sub(M_V, M_V, M_T);
                        }
                        if !has_hi || u_cmp(M_V, M_HI) == 0 {
                            u_copy(M_HI, M_V);
                        }
                        has_hi = 1;
                    } else {
                        if md_bstrict {
                            u_add(M_V, M_V, M_T);
                        }
                        if !has_lo || u_cmp(M_V, M_LO) == 2 {
                            u_copy(M_LO, M_V);
                        }
                        has_lo = 1;
                    }
                }
                k = k + 1;
            }
        }
        if s >= MAX_STMTS {
            rt_fatal(2);
        }
        s = s_next[s];
    }
    let d = SL_ARG0 + q;
    u_set(M_T, 1, 0, 0, 0);
    if has_lo && has_hi && u_cmp(M_LO, M_HI) != 2 {
        let c = rng_below(8);
        if c <= 1 {
            u_copy(d, M_LO);
        } else if c <= 3 {
            u_copy(d, M_HI);
        } else if c == 4 {
            u_add(d, M_HI, M_T);
        } else {
            u_sub(M_V, M_HI, M_LO);
            rng_u256(M_L);
            md_and(M_V, M_V, M_L);
            u_add(d, M_LO, M_V);
        }
    } else if has_hi {
        let c = rng_below(8);
        if c <= 1 {
            u_copy(d, M_HI);
        } else if c == 2 {
            md_half(d, M_HI);
        } else if c <= 4 {
            rng_u256(M_L);
            md_and(d, M_HI, M_L);
        } else if c == 5 {
            u_set(M_L, rng_next() & 0xffff, 0, 0, 0);
            md_and(d, M_HI, M_L);
        } else if c == 6 {
            u_zero(d);
        } else {
            u_add(d, M_HI, M_T);
        }
    } else if has_lo {
        let c = rng_below(8);
        if c <= 1 {
            u_copy(d, M_LO);
        } else if c <= 5 {
            u_set(M_L, rng_next() & 0xf, 0, 0, 0);
            u_add(d, M_LO, M_L);
        } else if c == 6 {
            u_sub(d, M_LO, M_T);
        } else {
            u_set(d, U64_MAX, U64_MAX, U64_MAX, U64_MAX);
        }
    }
    u_copy(IS_ARG + q, d);
    return 0;
}

// Parameter type ty's i-th key candidate (a pool index) and their number:
// addresses md_pool_n, u64 policy ids DST_U64S, bytes32 roles 0, 1, 2 and
// the role ids (tests/dst.rs steer's domains).
@total fn md_dom_n(ty: u64) -> u64 {
    if ty == 0 {
        return md_pool_n;
    }
    if ty == 2 {
        return DST_U64S;
    }
    if dst_pool < 3 {
        rt_fatal(2);
    }
    return 3 + dst_pool - DST_ADDRS;
}

fn md_dom(ty: u64, i: u64) -> u64 {
    if ty == 3 && i >= 3 {
        return i + DST_ADDRS - 3;
    }
    return i;
}

// steer() of tests/dst.rs over op's drawn arguments.
fn md_steer(op: u64) -> u64 {
    if op >= MAX_OPS {
        rt_fatal(2);
    }
    let p0 = op_p0[op];
    let np = op_np[op];
    md_op = op;
    md_sync_args(op);
    let p = 0;
    if np > MAX_PARAMS {
        rt_fatal(2);
    }
    while p < np fuel MAX_PARAMS {
        md_keep[p] = rng_below(4) == 0;
        p = p + 1;
    }
    let pass = 0;
    while pass < 2 fuel 2 {
        p = 0;
        if np > MAX_PARAMS {
            rt_fatal(2);
        }
        while p < np fuel MAX_PARAMS {
            let ty = dst_pa_ty(p0, p);
            if ty != 1 && !md_keep[p] {
                let orig = dst_argi[p];
                let ng = 0;
                let named = 1;
                let i = 0;
                while i < md_dom_n(ty) && i < DST_POOL fuel DST_POOL {
                    let x = md_dom(ty, i);
                    md_set_addr(op, p, x);
                    let r = md_all_pass(op, p);
                    if r == 2 {
                        named = 0;
                    }
                    if r == 1 {
                        if ng >= DST_POOL {
                            rt_fatal(2);
                        }
                        md_good[ng] = x;
                        ng = ng + 1;
                    }
                    i = i + 1;
                }
                if named && ng > 0 {
                    let r = rng_below(ng);
                    if r >= ng {
                        rt_fatal(2);
                    }
                    md_set_addr(op, p, md_good[r]);
                } else {
                    md_set_addr(op, p, orig);
                }
            }
            p = p + 1;
        }
        pass = pass + 1;
    }
    let q = 0;
    if np > MAX_PARAMS {
        rt_fatal(2);
    }
    while q < np fuel MAX_PARAMS {
        if dst_pa_ty(p0, q) == 1 {
            if rng_below(8) < 5 {
                md_steer_amount(op, q);
            }
        }
        q = q + 1;
    }
    return 0;
}

// Every argument of op for modes 1..4, into dst_argi and SL_ARG0...
fn mode_args(op: u64) -> u64 {
    if op >= MAX_OPS {
        rt_fatal(2);
    }
    let p0 = op_p0[op];
    let np = op_np[op];
    let j = 0;
    if np > MAX_PARAMS {
        rt_fatal(2);
    }
    while j < np fuel MAX_PARAMS {
        if dst_pa_ty(p0, j) == 0 {
            let a = 0;
            if dst_mode == 4 {
                a = rng_below(4);
            } else {
                a = address();
            }
            dst_argi[j] = a;
            if a >= U_POOL - SL_POOL || j >= MAX_PARAMS {
                rt_fatal(2);
            }
            u_copy(SL_ARG0 + j, SL_POOL + a);
        } else if dst_pa_ty(p0, j) == 2 {
            // A u64 is a pool entry; mode 4's pool entry 3 is 160 bits wide.
            let nu = DST_U64S;
            if dst_mode == 4 {
                nu = 3;
            }
            md_set_addr(op, j, rng_below(nu));
        } else if dst_pa_ty(p0, j) == 3 {
            md_set_addr(op, j, role());
        } else {
            md_value(SL_ARG0 + j);
        }
        j = j + 1;
    }
    if dst_mode == 2 || (dst_mode == 3 && rng_bool()) {
        md_steer(op);
    }
    md_fit_args(op);
    return 0;
}

// Every argument back inside its parameter's type after drawing and
// steering: a u128 cut to 128 bits, a u64 wider than 64 bits back to its
// pool entry. A wider value breaks the bounds the checker proved from the
// type (a MulV of a u64 and a u128 overflowed in the interpreter and
// trapped the DST).
fn md_fit_args(op: u64) -> u64 {
    if op >= MAX_OPS {
        rt_fatal(2);
    }
    let p0 = op_p0[op];
    let j = 0;
    while j < op_np[op] && j < MAX_PARAMS fuel MAX_PARAMS {
        let d = SL_ARG0 + j;
        if dst_pa_ty(p0, j) == 4 {
            if d >= U_LIMBS / 4 {
                rt_fatal(2);
            }
            limb[d * 4 + 2] = 0;
            limb[d * 4 + 3] = 0;
        } else if dst_pa_ty(p0, j) == 2 && (limb[d * 4 + 1] != 0 || limb[d * 4 + 2] != 0 || limb[d * 4 + 3] != 0) {
            md_set_addr(op, j, dst_argi[j]);
        }
        j = j + 1;
    }
    return 0;
}

fn md_put_w(s: u64, e: u64) -> u64 {
    let i = s;
    while i < e fuel 64 {
        put(md_words[i]);
        i = i + 1;
    }
    return 0;
}

// "mode M distinct reverts N never ok K" (modes 1..4); in mode 4 exits 1
// unless every op succeeded and 13 distinct reverts were seen, as
// tests/native_cover.rs asserts for tests/cover.tl.
fn mode_report() -> u64 {
    if dst_mode == 0 {
        return 0;
    }
    if dst_mode == 5 {
        return s2_report();
    }
    let nrev = 0;
    let i = 0;
    while i < DST_MAX_OPS * DST_MAX_ERRS && i < 16384 fuel 16384 {
        if nrev <= i {
            nrev = nrev + md_seen[i];
        }
        i = i + 1;
    }
    let never = 0;
    i = 0;
    while i < n_ops fuel MAX_OPS {
        if i >= DST_MAX_OPS {
            rt_fatal(2);
        }
        if dst_ok[i] == 0 && never <= i {
            never = never + 1;
        }
        i = i + 1;
    }
    md_put_w(0, 5);
    put_num(dst_mode);
    md_put_w(5, 23);
    put_num(nrev);
    md_put_w(23, 33);
    put_num(never);
    nl();
    flush();
    if dst_mode == 4 && (never != 0 || nrev != 13) {
        rt_fatal(1);
    }
    return 0;
}
@halts("a test or tool: bad input or a failed check stops it");
@kinds("outside the node: compares its STOP_ kinds as numbers");
