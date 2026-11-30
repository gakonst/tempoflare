// The DST's state store, PoolCells of src/exec.rs in tl0: every cell of the
// program for a fixed pool of addresses in one arena block, laid out
// cells[state][a][b] as little-endian U256 (four u64 limbs), which is the
// layout the native code reads and writes through its cell pointers. And
// the invariant evaluator, interp::check_invariants over this store, on
// 384-bit two's complement integers (sums of u256 cells, Add and Sub).
// Needs rt.tl, u256.tl and parse.tl's tables.

// The key pool of tests/dst.rs: DST_ADDRS addresses (the first DST_U64S
// double as u64 policy ids), then the role ids, then (run_seed_with) the
// program's address, bytes32 and u64-sized numeric constants not already
// in it: dst_pool entries, at most DST_POOL (the capacity: array sizes and
// fuel). dst_u64x[0..dst_n_u64x] are the numeric constants' pool indices
// (u64_extra).
const DST_POOL = 32;
const DST_POOL_BASE = 12;
@capacity(DST_POOL, fatal) var dst_pool: u64;
var dst_u64x: [u64; MAX_CONSTS];
@capacity(MAX_CONSTS, drop) var dst_n_u64x: u64;
const DST_ADDRS = 6;
const DST_U64S = 4;
// Limb slots past parse.tl's expression literals (0..65535), interp.tl's
// (65536..65565, 65582..65589), modes.tl's (65591..65596), num.tl's 65599 and parse.tl's
// constants (65600..65615); the pool at 65664..65695 (u256.tl's U_POOL).
const SL_POOL = 65664;
const SL_VAL = 65628;
const SL_EXIST = 65629;
const SL_PRE = 65630;
const SL_CI = 65631;
const SL_CN = 65632;
const SL_T = 65633;
const SL_ARG0 = 65640;
const DW_LIMBS = 6;
const DW_SLOTS = 64;

var dst_cells: u64;
// The cells the DST writes itself (cell_set) since dst/native_g0.tl's last
// call, which sends them to the module host first: (v, a, b) each, all of
// them once more than DST_DIRTY were written (dst_dirty_all), and
// dst_reset after store_clear (the pool and a zeroed store).
const DST_DIRTY = 4096;
var dst_dirty: [u64; 12288];
@capacity(DST_DIRTY, drop) var dst_ndirty: u64;
var dst_dirty_all: u64;
var dst_reset: u64;
var dst_wide: [u64; 384];
@capacity(DW_SLOTS, fatal) var dst_wsp: u64;

// The pool of tests/dst.rs: 0, 1, 2, 3, a TIP-20-prefixed address and the
// largest address; then PAUSE_ROLE, UNPAUSE_ROLE, ISSUER_ROLE,
// BURN_BLOCKED_ROLE, BURN_AT_ROLE and UNGRANTABLE_ROLE (max_u256).
// The cell store's static home: MAX_STATES * DST_POOL^2 cells of 32 bytes.
var dst_cellmem: [u8; 2097152];

// A zeroed store for n_states * dst_pool^2 cells at the start of
// dst_cellmem (as a fresh mapping would be): its address.
fn dst_cells_fresh() -> u64 {
    let ns = n_states;
    let pl = dst_pool;
    if ns > MAX_STATES || pl > DST_POOL || MAX_STATES * DST_POOL * DST_POOL * 32 > 2097152 {
        rt_fatal(2);
    }
    let w = ns * pl * pl * 4;
    let p = bufaddr(dst_cellmem);
    dst_reset = 1;
    dst_ndirty = 0;
    dst_dirty_all = 0;
    if p > 140737488355328 {
        rt_fatal(2);
    }
    let i = 0;
    while i < w && i < 262144 fuel 262144 {
        store64(p + i * 8, 0);
        i = i + 1;
    }
    return p;
}

fn pool_init() -> u64 {
    u_set(SL_POOL, 0, 0, 0, 0);
    u_set(SL_POOL + 1, 1, 0, 0, 0);
    u_set(SL_POOL + 2, 2, 0, 0, 0);
    u_set(SL_POOL + 3, 3, 0, 0, 0);
    u_set(SL_POOL + 4, 1, 0, 0x20c00000, 0);
    u_set(SL_POOL + 5, U64_MAX, U64_MAX, 4294967295, 0);
    u_set(SL_POOL + 6, 0x2e310312b816e46d, 0x9363da767d8bc92f, 0x10dc9f44dc697df7, 0x139c2898040ef169);
    u_set(SL_POOL + 7, 0xcf3dad6ff52b94ae, 0x7bd5169f8d87e319, 0xdd9e1b1b7fa72f25, 0x265b220c5a8891ef);
    u_set(SL_POOL + 8, 0xa9c1f1ba1f2aa122, 0x140da08e9b7d222f, 0x998f78687bfcb11b, 0x114e74f6ea3bd819);
    u_set(SL_POOL + 9, 0xdc98b1cd18c41cae, 0xacd4303574993f8c, 0x349eab611f5d1168, 0x7408fdc0d31c7bcb);
    u_set(SL_POOL + 10, 0x2bfdad7b1df90a27, 0xf1f3d6a61e4777cf, 0xeab1056c2dcc3068, 0x39f6ee57cf2acaf8);
    u_set(SL_POOL + 11, U64_MAX, U64_MAX, U64_MAX, U64_MAX);
    dst_pool = DST_POOL_BASE;
    dst_n_u64x = 0;
    let c = 0;
    while c < n_consts fuel MAX_CONSTS {
        let t = cn_ty[c];
        let numeric = (t == 1 || t == 2) && limb[(CN_SLOT + c) * 4 + 1] == 0 && limb[(CN_SLOT + c) * 4 + 2] == 0 && limb[(CN_SLOT + c) * 4 + 3] == 0;
        if t == 0 || t == 3 || numeric {
            let at = pool_find(CN_SLOT + c);
            if at == dst_pool {
                if dst_pool == DST_POOL {
                    rt_fatal(78);
                }
                u_copy(SL_POOL + dst_pool, CN_SLOT + c);
                dst_pool = dst_pool + 1;
            }
            if numeric && dst_n_u64x < MAX_CONSTS {
                dst_u64x[dst_n_u64x] = at;
                dst_n_u64x = dst_n_u64x + 1;
            }
        }
        c = c + 1;
    }
    dst_cells = dst_cells_fresh();
    return 0;
}

// The first pool index holding limb slot u's value, else dst_pool.
fn pool_find(u: u64) -> u64 {
    let i = 0;
    while i < dst_pool fuel DST_POOL {
        if u_cmp(u, SL_POOL + i) == 1 {
            return i;
        }
        i = i + 1;
    }
    return dst_pool;
}

fn store_clear() -> u64 {
    let i = 0;
    dst_reset = 1;
    dst_ndirty = 0;
    dst_dirty_all = 0;
    let base = bufaddr(dst_cellmem);
    if base > 140737488355328 {
        rt_fatal(2);
    }
    while i < n_states * dst_pool * dst_pool * 4 && i < 262144 fuel 262144 {
        store64(base + i * 8, 0);
        i = i + 1;
    }
    return 0;
}

@span(return, 32) fn cell_addr(v: u64, a: u64, b: u64) -> u64 {
    let pl = dst_pool;
    let base = bufaddr(dst_cellmem);
    if v >= MAX_STATES || a >= DST_POOL || b >= DST_POOL || pl > DST_POOL || base > 140737488355328 {
        rt_fatal(2);
    }
    return base + ((v * pl + a) * pl + b) * 32;
}

// Limb slot d = cell (v, a, b).
fn cell_get(d: u64, v: u64, a: u64, b: u64) -> u64 {
    let p = cell_addr(v, a, b);
    if p > 140737488355328 || d >= U_POOL {
        rt_fatal(2);
    }
    u_set(d, load64(p), load64(p + 8), load64(p + 16), load64(p + 24));
    return 0;
}

// Cell (v, a, b) = limb slot s.
fn cell_set(v: u64, a: u64, b: u64, s: u64) -> u64 {
    let p = cell_addr(v, a, b);
    let d = dst_ndirty;
    if d < DST_DIRTY {
        dst_dirty[d * 3] = v;
        dst_dirty[d * 3 + 1] = a;
        dst_dirty[d * 3 + 2] = b;
        dst_ndirty = d + 1;
    } else {
        dst_dirty_all = 1;
    }
    if p > 140737488355328 {
        rt_fatal(2);
    }
    let j = 0;
    while j < 4 fuel 4 {
        if s >= U_LIMBS / 4 {
            rt_fatal(2);
        }
        store64(p + j * 8, limb[s * 4 + j]);
        j = j + 1;
    }
    return 0;
}

// What the interpreter's state.get(Key { state: v, k0: pool[a], k1: pool[b] })
// returns: a scalar lives at key (0, 0) and a map[address] at (k0, 0), so a
// key with another k0 or k1 is absent (zero). Pool address 0 is index 0.
fn key_get(d: u64, v: u64, a: u64, b: u64) -> u64 {
    if v >= MAX_STATES {
        rt_fatal(2);
    }
    let k = st_kind[v];
    if d >= U_POOL {
        rt_fatal(2);
    }
    if (k == 0 && (a != 0 || b != 0)) || (k == 1 && b != 0) {
        u_zero(d);
        return 0;
    }
    cell_get(d, v, a, b);
    return 0;
}

// Wide (384-bit) integers in dst_wide, allocated as a stack.
@total fn w_new() -> u64 {
    if dst_wsp == DW_SLOTS {
        rt_fatal(70);
    }
    dst_wsp = dst_wsp + 1;
    return dst_wsp - 1;
}

@total fn w_set_slot(w: u64, s: u64) -> u64 {
    let i = 0;
    while i < DW_LIMBS fuel DW_LIMBS {
        if i < 4 {
            if s >= U_LIMBS / 4 || w >= 384 / DW_LIMBS {
                rt_fatal(2);
            }
            dst_wide[w * DW_LIMBS + i] = limb[s * 4 + i];
        } else {
            if w >= 384 / DW_LIMBS {
                rt_fatal(2);
            }
            dst_wide[w * DW_LIMBS + i] = 0;
        }
        i = i + 1;
    }
    return 0;
}

fn w_set_cell(w: u64, v: u64, a: u64, b: u64) -> u64 {
    let p = cell_addr(v, a, b);
    if p > 140737488355328 {
        rt_fatal(2);
    }
    let i = 0;
    while i < DW_LIMBS fuel DW_LIMBS {
        if i < 4 {
            if w >= 384 / DW_LIMBS {
                rt_fatal(2);
            }
            dst_wide[w * DW_LIMBS + i] = load64(p + i * 8);
        } else {
            if w >= 384 / DW_LIMBS {
                rt_fatal(2);
            }
            dst_wide[w * DW_LIMBS + i] = 0;
        }
        i = i + 1;
    }
    return 0;
}

// d = a + b (or a - b when sub), mod 2^384.
@total fn w_addsub(d: u64, a: u64, b: u64, sub: u64) -> u64 {
    let c = 0;
    let i = 0;
    while i < DW_LIMBS fuel DW_LIMBS {
        if a >= 384 / DW_LIMBS {
            rt_fatal(2);
        }
        let x = dst_wide[a * DW_LIMBS + i];
        if b >= 384 / DW_LIMBS {
            rt_fatal(2);
        }
        let y = dst_wide[b * DW_LIMBS + i];
        if sub {
            if d >= 384 / DW_LIMBS {
                rt_fatal(2);
            }
            dst_wide[d * DW_LIMBS + i] = sub64(x, y, c);
        } else {
            if d >= 384 / DW_LIMBS {
                rt_fatal(2);
            }
            dst_wide[d * DW_LIMBS + i] = add64(x, y, c);
        }
        c = u_carry;
        i = i + 1;
    }
    return 0;
}

// Signed: 0 if a < b, 1 if equal, 2 if a > b.
@total fn w_cmp(a: u64, b: u64) -> u64 {
    let i = DW_LIMBS;
    while i > 0 fuel DW_LIMBS {
        i = i - 1;
        if a >= 384 / DW_LIMBS {
            rt_fatal(2);
        }
        if a >= 384 / DW_LIMBS {
            rt_fatal(2);
        }
        if i >= DW_LIMBS {
            rt_fatal(2);
        }
        let x = dst_wide[a * DW_LIMBS + i];
        if b >= 384 / DW_LIMBS {
            rt_fatal(2);
        }
        if b >= 384 / DW_LIMBS {
            rt_fatal(2);
        }
        if i >= DW_LIMBS {
            rt_fatal(2);
        }
        let y = dst_wide[b * DW_LIMBS + i];
        if i == DW_LIMBS - 1 {
            x = x ^ 0x8000000000000000;
            y = y ^ 0x8000000000000000;
        }
        if x < y {
            return 0;
        }
        if x > y {
            return 2;
        }
    }
    return 1;
}

// The bound variable of the keyed invariant being checked, a pool index.
var ds_bound: u64;

// The pool index of an invariant key: KEY_BOUND's ds_bound, a constant's
// value's (0 when outside the pool: no cell is keyed by it), NO_KEY's 0.
fn ds_inv_key(k: u64) -> u64 {
    if k == KEY_BOUND {
        return ds_bound;
    }
    if k >= KEY_CONST && k < KEY_CELL {
        let i = 0;
        let pl = dst_pool;
        if pl > DST_POOL {
            rt_fatal(2);
        }
        let cs = CN_SLOT + k - KEY_CONST;
        if cs >= U_POOL {
            rt_fatal(2);
        }
        while i < pl fuel 64 {
            if u_cmp(cs, SL_POOL + i) == 1 {
                return i;
            }
            i = i + 1;
        }
        rt_fatal(72);
    }
    return 0;
}

// w = w * c mod 2^384 (c < 2^64; exact for the sums of u256 cells here).
@total fn w_mul64(w: u64, c: u64) -> u64 {
    let carry = 0;
    let i = 0;
    while i < DW_LIMBS fuel DW_LIMBS {
        if w >= 384 / DW_LIMBS {
            rt_fatal(2);
        }
        let lo = mul64(dst_wide[w * DW_LIMBS + i], c);
        let hi = m_hi;
        dst_wide[w * DW_LIMBS + i] = add64(lo, carry, 0);
        carry = wadd(hi, u_carry);
        i = i + 1;
    }
    return 0;
}

// w = -w mod 2^384.
@total fn w_neg(w: u64) -> u64 {
    let c = 0;
    let i = 0;
    while i < DW_LIMBS fuel DW_LIMBS {
        if w >= 384 / DW_LIMBS {
            rt_fatal(2);
        }
        dst_wide[w * DW_LIMBS + i] = sub64(0, dst_wide[w * DW_LIMBS + i], c);
        c = u_carry;
        i = i + 1;
    }
    return 0;
}

// w = floor(w / d) for 0 < d < 2^64, w signed.
fn w_div_floor(w: u64, d: u64) -> u64 {
    if w >= 384 / DW_LIMBS {
        rt_fatal(2);
    }
    let neg = dst_wide[w * DW_LIMBS + DW_LIMBS - 1] >> 63;
    if neg {
        w_neg(w);
    }
    let rem = 0;
    let i = DW_LIMBS;
    while i > 0 fuel DW_LIMBS {
        i = i - 1;
        if w >= 384 / DW_LIMBS {
            rt_fatal(2);
        }
        if i >= DW_LIMBS {
            rt_fatal(2);
        }
        let x = dst_wide[w * DW_LIMBS + i];
        let qv = 0;
        let b = 64;
        while b > 0 fuel 64 {
            b = b - 1;
            let top = rem >> 63;
            rem = (rem << 1) | ((x >> b) & 1);
            qv = qv << 1;
            if top == 1 {
                rem = wsub(rem, d);
                qv = qv | 1;
            } else if rem >= d {
                rem = rem - d;
                qv = qv | 1;
            }
        }
        if w >= 384 / DW_LIMBS {
            rt_fatal(2);
        }
        if i >= DW_LIMBS {
            rt_fatal(2);
        }
        dst_wide[w * DW_LIMBS + i] = qv;
    }
    if neg {
        if rem != 0 {
            let c = 1;
            let j = 0;
            while j < DW_LIMBS fuel DW_LIMBS {
                dst_wide[w * DW_LIMBS + j] = add64(dst_wide[w * DW_LIMBS + j], 0, c);
                c = u_carry;
                j = j + 1;
            }
        }
        w_neg(w);
    }
    return 0;
}

// Wide slot w = invariant expression e (Lit, Scalar, Map, Add, Sub, KSum,
// Mul, Div).
fn w_eval(e: u64, w: u64) -> u64 {
    return w_eval_d(ASM_MAX_DEPTH, e, w);
}

// w_eval with a depth budget dep, which the call-depth trap (ASM_MAX_DEPTH frames) bounds anyway.
@rec(ASM_MAX_DEPTH) fn w_eval_d(dep: u64, e: u64, w: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    if e >= MAX_EXPRS {
        rt_fatal(2);
    }
    let k = ek[e];
    if k == 0 {
        w_set_slot(w, e);
    } else if k == 3 {
        if e >= MAX_EXPRS {
            rt_fatal(2);
        }
        w_set_cell(w, e_a[e], 0, 0);
    } else if k == 4 {
        if e >= MAX_EXPRS {
            rt_fatal(2);
        }
        w_set_cell(w, e_a[e], ds_inv_key(e_b[e]), ds_inv_key(e_c[e]));
    } else if k == 7 {
        // sum(m): every cell of m.
        let x = w_new();
        u_zero(SL_VAL);
        w_set_slot(w, SL_VAL);
        let a = 0;
        while a < dst_pool fuel DST_POOL {
            let b = 0;
            while b < dst_pool fuel DST_POOL {
                if e >= MAX_EXPRS {
                    rt_fatal(2);
                }
                w_set_cell(x, e_a[e], a, b);
                w_addsub(w, w, x, 0);
                b = b + 1;
            }
            a = a + 1;
        }
        let sp = dst_wsp;
        if sp < 1 {
            rt_fatal(2);
        }
        dst_wsp = sp - 1;
    } else if k == 8 {
        let x = w_new();
        u_zero(SL_VAL);
        w_set_slot(w, SL_VAL);
        if e >= MAX_EXPRS {
            rt_fatal(2);
        }
        let a = ds_inv_key(e_b[e]);
        let b = 0;
        while b < dst_pool fuel DST_POOL {
            w_set_cell(x, e_a[e], a, b);
            w_addsub(w, w, x, 0);
            b = b + 1;
        }
        let sp = dst_wsp;
        if sp < 1 {
            rt_fatal(2);
        }
        dst_wsp = sp - 1;
    } else if k == 9 {
        if e >= MAX_EXPRS {
            rt_fatal(2);
        }
        w_eval_d(dep - 1, e_a[e], w);
        if e >= MAX_EXPRS {
            rt_fatal(2);
        }
        let bi = e_b[e];
        if bi >= U_LIMBS / 4 {
            rt_fatal(2);
        }
        w_mul64(w, limb[bi * 4]);
    } else if k == 10 {
        if e >= MAX_EXPRS {
            rt_fatal(2);
        }
        w_eval_d(dep - 1, e_a[e], w);
        if e >= MAX_EXPRS {
            rt_fatal(2);
        }
        let bi = e_b[e];
        if bi >= U_LIMBS / 4 {
            rt_fatal(2);
        }
        w_div_floor(w, limb[bi * 4]);
    } else if k == 5 || k == 6 {
        let l = w_new();
        let r = w_new();
        if e >= MAX_EXPRS {
            rt_fatal(2);
        }
        w_eval_d(dep - 1, e_a[e], l);
        w_eval_d(dep - 1, e_b[e], r);
        w_addsub(w, l, r, k == 6);
        let sp = dst_wsp;
        if sp < 2 {
            rt_fatal(2);
        }
        dst_wsp = sp - 2;
    } else {
        rt_fatal(71);
    }
    return 0;
}

@total fn ds_cmp_holds(op: u64, c: u64) -> u64 {
    if op == 0 {
        return c != 2;
    }
    if op == 1 {
        return c == 0;
    }
    if op == 2 {
        return c != 0;
    }
    if op == 3 {
        return c == 2;
    }
    if op == 4 {
        return c == 1;
    }
    return c != 1;
}

// Whether invariant i's atoms hold on the native store.
fn ds_atoms_hold(i: u64) -> u64 {
    let holds = 1;
    let k = inv_a[i];
    while k < ds_inv_end(i) && k < MAX_ATOMS fuel MAX_ATOMS {
        let l = w_new();
        let r = w_new();
        w_eval(a_y[k], l);
        w_eval(a_z[k], r);
        if !ds_cmp_holds(a_x[k], w_cmp(l, r)) {
            holds = 0;
        }
        dst_wsp = 0;
        k = k + 1;
    }
    return holds;
}

// The first invariant that fails on the native store, or NIL when all hold.
fn store_invariants() -> u64 {
    dst_wsp = 0;
    let i = 0;
    while i < n_invs fuel MAX_INVS {
        let holds = 1;
        if inv_kind[i] == 1 {
            let s = w_new();
            let t = w_new();
            let x = w_new();
            u_zero(SL_VAL);
            w_set_slot(s, SL_VAL);
            let a = 0;
            while a < dst_pool fuel DST_POOL {
                let b = 0;
                while b < dst_pool fuel DST_POOL {
                    w_set_cell(x, inv_a[i], a, b);
                    w_addsub(s, s, x, 0);
                    b = b + 1;
                }
                a = a + 1;
            }
            w_set_cell(t, inv_b[i], 0, 0);
            holds = w_cmp(s, t) == 1;
            dst_wsp = 0;
        } else if inv_kind[i] == 2 {
            // A keyed invariant at every pool value of its variable (index
            // 0 is the zero default; a value no cell is keyed by reads as
            // the zero instance).
            ds_bound = 0;
            while ds_bound < dst_pool fuel DST_POOL {
                if !ds_atoms_hold(i) {
                    holds = 0;
                }
                ds_bound = ds_bound + 1;
            }
        } else if inv_kind[i] >= 3 {
            // A step invariant (old() or when; kind 3, keyed 4) is about one
            // op's transition, which tlc check proves; a state has nothing
            // to evaluate (interp.tl's it_check_invariants skips it too).
            holds = 1;
        } else {
            holds = ds_atoms_hold(i);
        }
        if !holds {
            return i;
        }
        i = i + 1;
    }
    return NIL;
}

// inv_a[i] + inv_b[i], the end of invariant i's atoms (both at most
// MAX_ATOMS on any parse), in a form the checks bound.
@total fn ds_inv_end(i: u64) -> u64 {
    if i >= MAX_INVS {
        rt_fatal(2);
    }
    let a = inv_a[i];
    let b = inv_b[i];
    if a > MAX_ATOMS || b > MAX_ATOMS {
        rt_fatal(2);
    }
    return a + b;
}
@halts("a test or tool: bad input or a failed check stops it");
