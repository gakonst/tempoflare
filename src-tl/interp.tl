// The tl-ledger interpreter in tl0, a port of src/interp.rs (the executable
// spec) over parse.tl's flat AST and u256.tl/num.tl's limb pools. Build
// after rt.tl u256.tl num.tl lex.tl parse.tl; drivers/interp.tl is its
// differential driver.
//
// State maps (variable, k0, k1) to a U256, absent meaning 0: an
// open-addressing hash table in the arena, whose entries are 14 words
// (used, variable, k0 limbs, k1 limbs, value limbs). A zero value counts as
// absent, so put never deletes. Arithmetic is checked: an overflow is a
// fault. A failed require reverts the operation: every write is journaled
// (key and old value) and rolled back in reverse order.

// Limb-pool slots past the parser's expression slots (slot = expression id
// for literals); num.tl keeps U_TD = 65599.
const IS_ARG = 65536;
const IS_LOC = 65542;
const IS_T0 = 65558;
const IS_T1 = 65559;
const IS_T2 = 65560;
const IS_K0 = 65561;
const IS_K1 = 65562;
const IS_CUR = 65563;
const IS_V = 65564;
const IS_ZERO = 65565;
// The bound variable of a keyed invariant (KEY_BOUND's value).
const IS_BOUND = 65566;
const IS_MT = 65567;
// Node keys' (KEY_NODE) key values, two slots per nesting level.
const IS_KN = 65581;
const N_LOCALS = 16;
// A bound on the table size, for loop fuel: 2^26 entries is 7 GiB, past the
// arena.
const MAX_TAB = 67108864;

const ENT_WORDS = 14;
const JR_WORDS = 13;
const FNV_OFF = 14695981039346656037;
const FNV_PRIME = 1099511628211;

// Why an operation stopped: 0 running, 1 revert (name at stop_s..stop_e),
// 2 overflow fault, 3 underflow fault.
const STOP_NONE = 0;
const STOP_REVERT = 1;
const STOP_OVERFLOW = 2;
const STOP_UNDERFLOW = 3;
// lang3: a DivV by zero (a checked program never divides by zero).
const STOP_DIVZERO = 4;

// A walk past IT_WALK_FUEL links, or whose writes would fill the journal (a
// cycle, which the reference walks until its gas runs out), reverts with the
// walk's token as its name.
const IT_WALK_FUEL = 65536;
const IT_WALK_JR = 16384;

@range(140737488355328) var tab: u64;
@range(134217728) var tab_cap: u64;
@range(134217728) var tab_used: u64;
@range(140737488355328) var jr: u64;
@range(81922) var jr_n: u64;
@range(140737488355328) var vs: u64;
@range(65537) var vs_n: u64;
// The journal's and value stack's sizes in bytes, as allocated; the table
// st_grow moves entries out of, and its size in bytes.
@range(140737488355328) var jr_bytes: u64;
@range(140737488355328) var vs_bytes: u64;
@range(140737488355328) var tab_old: u64;
@range(140737488355328) var tab_old_bytes: u64;
// blk_at's blocks, and the bytes the journal and the value stack are
// allocated past their last record (112 - 32: a value stack slot).
const IP_TAB = 0;
const IP_OLD = 1;
const IP_JR = 2;
const IP_VS = 3;
const IP_PAD = 80;
// st_ix's absent key: past every index (tab_cap <= 2^27).
const IP_NOIX = 134217728;
var stop: u64;
var stop_s: u64;
var stop_e: u64;

fn interp_init() -> u64 {
    tab_cap = 64;
    tab = ip_alloc(tab_cap * ENT_WORDS * 8);
    tab_used = 0;
    // Each statement runs at most once per operation, a for loop's or a
    // walk's body once per element or link: the journal has IT_WALK_JR
    // entries more, which a walk stops short of (a for loop's arrays are
    // short), and the value stack never outgrows its size.
    let jb = (n_stmts + 1 + IT_WALK_JR) * JR_WORDS * 8 + IP_PAD;
    let vb = (n_exprs + 1) * 32 + IP_PAD;
    jr = ip_alloc(jb);
    jr_bytes = jb;
    vs = ip_alloc(vb);
    vs_bytes = vb;
    u_zero(IS_ZERO);
    return 0;
}

// Empty the state (every cell back to 0), keeping the table's memory.
fn interp_reset() -> u64 {
    // Words w < min(tab_cap * ENT_WORDS, MAX_TAB), entry by entry.
    let i = 0;
    while i < tab_cap && i < MAX_TAB fuel MAX_TAB {
        let e = ent(i);
        let j = 0;
        while j < ENT_WORDS fuel ENT_WORDS {
            if i * ENT_WORDS + j < MAX_TAB {
                store64(e + j * 8, 0);
            }
            j = j + 1;
        }
        i = i + 1;
    }
    tab_used = 0;
    jr_n = 0;
    vs_n = 0;
    stop = STOP_NONE;
    return 0;
}

// ---- the state store ----

@total fn mix(h: u64, v: u64) -> u64 {
    return wmul(h ^ v, FNV_PRIME);
}

// The bucket hash of (s, limb slot k0, limb slot k1).
@total fn key_hash(s: u64, k0: u64, k1: u64) -> u64 {
    let h = mix(FNV_OFF, s);
    let i = 0;
    while i < 4 fuel 4 {
        if k0 >= U_LIMBS / 4 {
            fail(K_LIMIT, 0);
        }
        h = mix(h, limb[k0 * 4 + i]);
        i = i + 1;
    }
    i = 0;
    while i < 4 fuel 4 {
        if k1 >= U_LIMBS / 4 {
            fail(K_LIMIT, 0);
        }
        h = mix(h, limb[k1 * 4 + i]);
        i = i + 1;
    }
    return h ^ (h >> 29);
}

// The one arena allocation site of the interpreter's blocks.
fn ip_alloc(n: u64) -> u64 {
    return rt_alloc(n);
}

// The k bytes at byte offset off of block t's n bytes, as a region. The
// blocks' addresses live in globals (tab, tab_old, jr, vs: ip_alloc's, of
// the sizes kept beside them) and an array argument's words in it_aptr (the
// n bytes its caller passed it_arr_set), so this is the one place either
// becomes a region; the window's bounds are checked here.
@trusted("t is the base of n mapped bytes: an ip_alloc block of the size kept beside it (tab_cap, tab_old_bytes, jr_bytes, vs_bytes) or the array words it_arr_set's caller passed; off <= n and k <= n - off are checked (halts otherwise), so t + off maps k bytes") @span(return, k) fn ip_win(t: u64, n: u64, off: u64, k: u64) -> u64 {
    if off > n {
        fail(K_LIMIT, 0);
    }
    if n - off < k {
        fail(K_LIMIT, 0);
    }
    return t + off;
}

// The 112 bytes at byte offset off of block b: the state table (IP_TAB),
// the table st_grow moves out of (IP_OLD), the journal (IP_JR) or the
// value stack (IP_VS). Their addresses live in globals, which ip_win makes
// regions; the journal and the value stack have IP_PAD
// bytes past their last record, so each record has 112 bytes mapped.
fn blk_at(b: u64, off: u64) -> u64 {
    let t = tab;
    let n = tab_cap * ENT_WORDS * 8;
    if b == IP_OLD {
        t = tab_old;
        n = tab_old_bytes;
    } else if b == IP_JR {
        t = jr;
        n = jr_bytes;
    } else if b == IP_VS {
        t = vs;
        n = vs_bytes;
    }
    return ip_win(t, n, off, 112);
}

fn ent(i: u64) -> u64 {
    if i >= MAX_TAB * 2 {
        fail(K_LIMIT, 0);
    }
    return blk_at(IP_TAB, i * ENT_WORDS * 8);
}

fn ent_is(e: u64, s: u64, k0: u64, k1: u64) -> u64 {
    if load64(e + 8) != s {
        return 0;
    }
    let i = 0;
    while i < 4 fuel 4 {
        if k0 >= U_LIMBS / 4 {
            fail(K_LIMIT, 0);
        }
        if k0 >= U_LIMBS / 4 {
            fail(K_LIMIT, 0);
        }
        if i >= 4 || k1 >= U_LIMBS / 4 || e >= 140737488355328 {
            fail(K_LIMIT, 0);
        }
        if load64(e + 16 + i * 8) != limb[k0 * 4 + i] || load64(e + 48 + i * 8) != limb[k1 * 4 + i] {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

// The index of (s, k0, k1)'s entry, or IP_NOIX when absent and !ins; with
// ins an absent key gets a fresh entry holding 0 (st_room first).
fn st_ix(s: u64, k0: u64, k1: u64, ins: u64) -> u64 {
    if tab_cap == 0 {
        fail(K_LIMIT, 0);
    }
    let mask = tab_cap - 1;
    let i = key_hash(s, k0, k1) & mask;
    let fk155 = 0;
    while fk155 < MAX_TAB fuel MAX_TAB {
        let e = ent(i);
        if load64(e) == 0 {
            if !ins {
                return IP_NOIX;
            }
            store64(e, 1);
            store64(e + 8, s);
            let j = 0;
            while j < 4 fuel 4 {
                if k0 >= U_LIMBS / 4 {
                    fail(K_LIMIT, 0);
                }
                store64(e + 16 + j * 8, limb[k0 * 4 + j]);
                if k1 >= U_LIMBS / 4 {
                    fail(K_LIMIT, 0);
                }
                store64(e + 48 + j * 8, limb[k1 * 4 + j]);
                j = j + 1;
            }
            let u = tab_used;
            if u >= MAX_TAB * 2 {
                fail(K_LIMIT, 0);
            }
            tab_used = u + 1;
            return i;
        }
        if ent_is(e, s, k0, k1) {
            return i;
        }
        i = (i + 1) & mask;
        fk155 = fk155 + 1;
    }
    if fk155 >= MAX_TAB {
        fail(K_LIMIT, 0);
    }
    return IP_NOIX;
}

// Room for one more entry when ins: the table stays at most half full.
fn st_room(ins: u64) -> u64 {
    if ins && (tab_used + 1) * 2 > tab_cap {
        st_grow();
    }
    return 0;
}

// The entry for (s, k0, k1): its address, or 0 when absent and !ins; with
// ins an absent key gets a fresh entry holding 0.
fn st_find(s: u64, k0: u64, k1: u64, ins: u64) -> u64 {
    st_room(ins);
    let x = st_ix(s, k0, k1, ins);
    if x == IP_NOIX {
        return 0;
    }
    return ent(x);
}

// Double the table, moving every entry that holds a nonzero value.
fn st_grow() -> u64 {
    let old_cap = tab_cap;
    if old_cap > MAX_TAB {
        fail(K_LIMIT, 0);
    }
    tab_old = tab;
    tab_old_bytes = old_cap * ENT_WORDS * 8;
    tab_cap = old_cap * 2;
    tab = ip_alloc(old_cap * 2 * ENT_WORDS * 8);
    tab_used = 0;
    let i = 0;
    while i < old_cap fuel MAX_TAB {
        let e = blk_at(IP_OLD, i * ENT_WORDS * 8);
        if load64(e) != 0 && (load64(e + 80) | load64(e + 88) | load64(e + 96) | load64(e + 104)) != 0 {
            let j = 0;
            while j < 4 fuel 4 {
                limb[IS_T2 * 4 + j] = load64(e + 16 + j * 8);
                limb[IS_CUR * 4 + j] = load64(e + 48 + j * 8);
                j = j + 1;
            }
            // The new table has room: it holds fewer entries than the old.
            let n = ent(st_ix(load64(e + 8), IS_T2, IS_CUR, 1));
            j = 0;
            while j < 4 fuel 4 {
                store64(n + 80 + j * 8, load64(e + 80 + j * 8));
                j = j + 1;
            }
        }
        i = i + 1;
    }
    return 0;
}

// limb slot d = state[(s, k0, k1)].
fn st_get(d: u64, s: u64, k0: u64, k1: u64) -> u64 {
    let x = st_ix(s, k0, k1, 0);
    if d >= U_LIMBS / 4 {
        fail(K_LIMIT, 0);
    }
    let j = 0;
    if x == IP_NOIX {
        while j < 4 fuel 4 {
            limb[d * 4 + j] = 0;
            j = j + 1;
        }
        return 0;
    }
    let e = ent(x);
    while j < 4 fuel 4 {
        limb[d * 4 + j] = load64(e + 80 + j * 8);
        j = j + 1;
    }
    return 0;
}

// state[(s, k0, k1)] = limb slot v.
fn st_put(s: u64, k0: u64, k1: u64, v: u64) -> u64 {
    let ins = u_is_zero(v) == 0;
    st_room(ins);
    let x = st_ix(s, k0, k1, ins);
    if x == IP_NOIX {
        return 0;
    }
    let e = ent(x);
    let j = 0;
    while j < 4 fuel 4 {
        if v >= U_LIMBS / 4 {
            fail(K_LIMIT, 0);
        }
        store64(e + 80 + j * 8, limb[v * 4 + j]);
        j = j + 1;
    }
    return 0;
}

// Limb slot d = the value of KeyRef k (parse.tl's codes): a parameter's
// argument, NO_KEY's 0, a constant's value, a cell key's current value
// (state s at key (argument k, 0)), a scalar key's (KEY_SCALAR) or a node
// key's (KEY_NODE, its own keys resolved first, at nesting level lv), and
// KEY_BOUND's IS_BOUND. Keys read cells no earlier statement on the path
// writes, so in an accepted program each is its pre-state value.
fn key_val(d: u64, k: u64) -> u64 {
    return key_val_at(3, d, k);
}

// At nesting level lv = 3 - r (r the @rec depth: 3 levels of node keys).
@rec(3) fn key_val_at(r: u64, d: u64, k: u64) -> u64 {
    if r > 3 {
        fail(K_LIMIT, 0);
    }
    let lv = 3 - r;
    if d >= U_POOL {
        fail(K_LIMIT, 0);
    }
    if k == NO_KEY {
        u_zero(d);
    } else if k == KEY_BOUND {
        u_copy(d, IS_BOUND);
    } else if k < KEY_CONST {
        if k >= U_POOL - IS_ARG {
            fail(K_LIMIT, 0);
        }
        u_copy(d, IS_ARG + k);
    } else if k < KEY_CELL {
        let ci = k - KEY_CONST;
        if ci >= U_POOL - CN_SLOT {
            fail(K_LIMIT, 0);
        }
        u_copy(d, CN_SLOT + ci);
    } else if k < KEY_SCALAR {
        let c = k - KEY_CELL;
        st_get(d, c >> 3, IS_ARG + (c & 7), IS_ZERO);
    } else if k < KEY_NODE {
        st_get(d, k - KEY_SCALAR, IS_ZERO, IS_ZERO);
    } else {
        let n = k - KEY_NODE;
        if r == 0 {
            rt_fatal(77);
        }
        if n >= MAX_KNODES {
            fail(K_LIMIT, 0);
        }
        key_val_at(r - 1, IS_KN + lv * 2, kn_k0[n]);
        key_val_at(r - 1, IS_KN + lv * 2 + 1, kn_k1[n]);
        st_get(d, kn_st[n], IS_KN + lv * 2, IS_KN + lv * 2 + 1);
    }
    return 0;
}

// d = a * c for c < 2^64; 1 on overflow past 2^256 (Mul's checked_mul).
fn u_mul64(d: u64, a: u64, c: u64) -> u64 {
    let carry = 0;
    let i = 0;
    while i < 4 fuel 4 {
        let lo = mul64(limb[a * 4 + i], c);
        let hi = m_hi;
        let s = add64(lo, carry, 0);
        limb[d * 4 + i] = s;
        carry = wadd(hi, u_carry);
        i = i + 1;
    }
    return carry != 0;
}

// lang3 (MulV): d = a * b; 1 on overflow past 2^256.
var it_m8: [u64; 8];
fn u_mul256(d: u64, a: u64, b: u64) -> u64 {
    let i = 0;
    while i < 8 fuel 8 {
        it_m8[i] = 0;
        i = i + 1;
    }
    i = 0;
    while i < 4 fuel 4 {
        let carry = 0;
        let j = 0;
        while j < 4 fuel 4 {
            let lo = mul64(limb[a * 4 + i], limb[b * 4 + j]);
            let hi = m_hi;
            let s1 = add64(it_m8[i + j], lo, 0);
            let c1 = u_carry;
            it_m8[i + j] = add64(s1, carry, 0);
            carry = wadd(wadd(hi, c1), u_carry);
            j = j + 1;
        }
        it_m8[i + 4] = carry;
        i = i + 1;
    }
    i = 0;
    while i < 4 fuel 4 {
        limb[d * 4 + i] = it_m8[i];
        i = i + 1;
    }
    return (it_m8[4] | it_m8[5] | it_m8[6] | it_m8[7]) != 0;
}

// lang3 (DivV): d = floor(a / b) for b != 0, shift and subtract (d may be
// a or b).
var it_q: [u64; 4];
var it_r: [u64; 5];
fn u_div256(d: u64, a: u64, b: u64) -> u64 {
    let i = 0;
    while i < 4 fuel 4 {
        it_q[i] = 0;
        it_r[i] = 0;
        i = i + 1;
    }
    it_r[4] = 0;
    let bit = 256;
    while bit > 0 fuel 256 {
        bit = bit - 1;
        if a >= U_LIMBS / 4 {
            fail(K_LIMIT, 0);
        }
        let c = (limb[a * 4 + (bit >> 6)] >> (bit & 63)) & 1;
        let k = 0;
        while k < 5 fuel 5 {
            let x = it_r[k];
            it_r[k] = ((x << 1) & U64_MAX) | c;
            c = x >> 63;
            k = k + 1;
        }
        // r >= b: r has a fifth limb, else compare from the top.
        let ge = it_r[4] != 0;
        if !ge {
            ge = 1;
            k = 4;
            let done = 0;
            while k > 0 && !done fuel 4 {
                k = k - 1;
                if b >= U_LIMBS / 4 || k >= 5 {
                    fail(K_LIMIT, 0);
                }
                if it_r[k] != limb[b * 4 + k] {
                    if b >= U_LIMBS / 4 || k >= 5 {
                        fail(K_LIMIT, 0);
                    }
                    ge = it_r[k] > limb[b * 4 + k];
                    done = 1;
                }
            }
        }
        if ge {
            let bw = 0;
            k = 0;
            while k < 4 fuel 4 {
                it_r[k] = sub64(it_r[k], limb[b * 4 + k], bw);
                bw = u_carry;
                k = k + 1;
            }
            // r >= b, so the borrow out of the low limbs fits limb 4.
            let r4 = it_r[4];
            if bw > r4 {
                fail(K_LIMIT, 0);
            }
            it_r[4] = r4 - bw;
            it_q[bit >> 6] = it_q[bit >> 6] | (1 << (bit & 63));
        }
    }
    i = 0;
    while i < 4 fuel 4 {
        limb[d * 4 + i] = it_q[i];
        i = i + 1;
    }
    return 0;
}

// d = floor(a / k) for 0 < k < 2^64 (Div).
fn u_div64(d: u64, a: u64, k: u64) -> u64 {
    if k <= M32 {
        u_divmod32(d, a, k);
        return 0;
    }
    let rem = 0;
    let i = 4;
    while i > 0 fuel 4 {
        i = i - 1;
        if a >= U_LIMBS / 4 {
            fail(K_LIMIT, 0);
        }
        if i >= 4 {
            fail(K_LIMIT, 0);
        }
        let x = limb[a * 4 + i];
        let qv = 0;
        let b = 64;
        while b > 0 fuel 64 {
            b = b - 1;
            let top = rem >> 63;
            rem = (rem << 1) | ((x >> b) & 1);
            qv = qv << 1;
            if top == 1 {
                // 2^64 + rem - k, below k: rem - k mod 2^64.
                rem = wsub(rem, k);
                qv = qv | 1;
            } else if rem >= k {
                rem = rem - k;
                qv = qv | 1;
            }
        }
        if d >= U_LIMBS / 4 {
            fail(K_LIMIT, 0);
        }
        if i >= 4 {
            fail(K_LIMIT, 0);
        }
        limb[d * 4 + i] = qv;
    }
    return 0;
}

// The key of a map reference (KeyRef codes k0 and k1) into IS_K0, IS_K1.
fn map_key(k0: u64, k1: u64) -> u64 {
    key_val(IS_K0, k0);
    key_val(IS_K1, k1);
    return 0;
}

@total fn scalar_key() -> u64 {
    u_zero(IS_K0);
    u_zero(IS_K1);
    return 0;
}

// ---- the value stack (arena, 4 words a value) ----

fn push(a: u64) -> u64 {
    let n = vs_n;
    if n > MAX_EXPRS {
        fail(K_LIMIT, 0);
    }
    let p = blk_at(IP_VS, n * 32);
    let j = 0;
    while j < 4 fuel 4 {
        if a >= U_LIMBS / 4 {
            fail(K_LIMIT, 0);
        }
        store64(p + j * 8, limb[a * 4 + j]);
        j = j + 1;
    }
    vs_n = n + 1;
    return 0;
}

fn pop(d: u64) -> u64 {
    if vs_n == 0 {
        fail(K_LIMIT, 0);
    }
    vs_n = vs_n - 1;
    let p = blk_at(IP_VS, vs_n * 32);
    let j = 0;
    while j < 4 fuel 4 {
        if d >= U_LIMBS / 4 {
            fail(K_LIMIT, 0);
        }
        limb[d * 4 + j] = load64(p + j * 8);
        j = j + 1;
    }
    return 0;
}

// ---- evaluation ----

// Push the value of expression id, or set stop on a fault.
fn it_eval(id: u64) -> u64 {
    return it_eval_d(MAX_EXPRS, id);
}

// Its depth: a child's id is below its parent's (parse.tl adds children
// first), so the recursion is at most MAX_EXPRS deep.
@rec(MAX_EXPRS) fn it_eval_d(dep: u64, id: u64) -> u64 {
    if dep == 0 {
        fail(K_LIMIT, 0);
    }
    if id >= MAX_EXPRS {
        fail(K_LIMIT, 0);
    }
    let k = ek[id];
    if k == 0 {
        return push(id);
    }
    if k == 1 || k == 2 {
        let x = e_a[id];
        if x >= U_LIMBS / 4 {
            fail(K_LIMIT, 0);
        }
        if k == 1 {
            return push(IS_ARG + x);
        }
        return push(IS_LOC + x);
    }
    if k == 3 {
        scalar_key();
        st_get(IS_V, e_a[id], IS_K0, IS_K1);
        return push(IS_V);
    }
    if k == 4 {
        map_key(e_b[id], e_c[id]);
        st_get(IS_V, e_a[id], IS_K0, IS_K1);
        return push(IS_V);
    }
    if k == 9 || k == 10 {
        it_eval_d(dep - 1, e_a[id]);
        if stop != STOP_NONE {
            return 0;
        }
        pop(IS_T0);
        if id >= MAX_EXPRS {
            fail(K_LIMIT, 0);
        }
        let cb = e_b[id];
        if cb >= U_LIMBS / 4 {
            fail(K_LIMIT, 0);
        }
        let c = limb[cb * 4];
        if k == 9 {
            if u_mul64(IS_T2, IS_T0, c) {
                stop = STOP_OVERFLOW;
                return 0;
            }
        } else {
            u_div64(IS_T2, IS_T0, c);
        }
        return push(IS_T2);
    }
    it_eval_d(dep - 1, e_a[id]);
    if stop != STOP_NONE {
        return 0;
    }
    it_eval_d(dep - 1, e_b[id]);
    if stop != STOP_NONE {
        return 0;
    }
    pop(IS_T1);
    pop(IS_T0);
    if k == 11 {
        if u_mul256(IS_T2, IS_T0, IS_T1) {
            stop = STOP_OVERFLOW;
            return 0;
        }
        return push(IS_T2);
    }
    if k == 12 {
        if u_is_zero(IS_T1) {
            stop = STOP_DIVZERO;
            return 0;
        }
        u_div256(IS_T2, IS_T0, IS_T1);
        return push(IS_T2);
    }
    if k == 5 {
        if u_add(IS_T2, IS_T0, IS_T1) {
            stop = STOP_OVERFLOW;
            return 0;
        }
    } else if u_sub(IS_T2, IS_T0, IS_T1) {
        stop = STOP_UNDERFLOW;
        return 0;
    }
    return push(IS_T2);
}

// CmpOp::holds for cmp = u_cmp(l, r) (0 less, 1 equal, 2 greater).
@total fn holds(op: u64, cmp: u64) -> u64 {
    if op == 0 {
        return cmp != 2;
    }
    if op == 1 {
        return cmp == 0;
    }
    if op == 2 {
        return cmp != 0;
    }
    if op == 3 {
        return cmp == 2;
    }
    if op == 4 {
        return cmp == 1;
    }
    return cmp != 1;
}

// The conjunction of atoms a0..a0+n, short-circuiting as the native code
// does; 0 with stop set on a fault.
fn it_eval_cond(a0: u64, n: u64) -> u64 {
    if a0 > MAX_ATOMS || n > MAX_ATOMS {
        fail(K_LIMIT, 0);
    }
    let k = a0;
    while k < a0 + n && k < MAX_ATOMS fuel MAX_ATOMS {
        let h = 0;
        if ak[k] == 1 {
            let ay = a_y[k];
            let az = a_z[k];
            if ay >= U_POOL - IS_ARG || az >= U_POOL - IS_ARG {
                fail(K_LIMIT, 0);
            }
            h = (u_cmp(IS_ARG + ay, IS_ARG + az) == 1) == a_x[k];
        } else {
            it_eval(a_y[k]);
            if stop != STOP_NONE {
                return 0;
            }
            it_eval(a_z[k]);
            if stop != STOP_NONE {
                return 0;
            }
            pop(IS_T1);
            pop(IS_T0);
            h = holds(a_x[k], u_cmp(IS_T0, IS_T1));
        }
        if !h {
            return 0;
        }
        k = k + 1;
    }
    return 1;
}

fn journal(s: u64) -> u64 {
    let n = jr_n;
    if n > MAX_STMTS + IT_WALK_JR {
        fail(K_LIMIT, 0);
    }
    let e = blk_at(IP_JR, n * JR_WORDS * 8);
    store64(e, s);
    let j = 0;
    while j < 4 fuel 4 {
        store64(e + 8 + j * 8, limb[IS_K0 * 4 + j]);
        store64(e + 40 + j * 8, limb[IS_K1 * 4 + j]);
        store64(e + 72 + j * 8, limb[IS_CUR * 4 + j]);
        j = j + 1;
    }
    jr_n = n + 1;
    return 0;
}

fn rollback() -> u64 {
    let fk681 = 0;
    while fk681 < MAX_STMTS && jr_n > 0 fuel MAX_STMTS {
        jr_n = jr_n - 1;
        let e = blk_at(IP_JR, jr_n * JR_WORDS * 8);
        let j = 0;
        while j < 4 fuel 4 {
            limb[IS_K0 * 4 + j] = load64(e + 8 + j * 8);
            limb[IS_K1 * 4 + j] = load64(e + 40 + j * 8);
            limb[IS_V * 4 + j] = load64(e + 72 + j * 8);
            j = j + 1;
        }
        st_put(load64(e), IS_K0, IS_K1, IS_V);
        fk681 = fk681 + 1;
    }
    if fk681 >= MAX_STMTS {
        if jr_n > 0 {
            fail(K_LIMIT, 0);
        }
    }
    return 0;
}

fn exec_block(s: u64) -> u64 {
    return exec_block_d(MAX_STMTS, s);
}

// Its depth: a block's statements are added before the if holding it, so the
// recursion is at most MAX_STMTS deep.
@rec(MAX_STMTS) fn exec_block_d(dep: u64, s: u64) -> u64 {
    if dep == 0 {
        fail(K_LIMIT, 0);
    }
    let fk697 = 0;
    while fk697 < MAX_STMTS && s < MAX_STMTS fuel MAX_STMTS {
        if s >= MAX_STMTS {
            fail(K_LIMIT, 0);
        }
        let k = sk[s];
        if k == 0 {
            if s >= MAX_STMTS {
                fail(K_LIMIT, 0);
            }
            let c = it_eval_cond(s_a[s], s_b[s]);
            if stop != STOP_NONE {
                return 0;
            }
            if !c {
                stop = STOP_REVERT;
                if s >= MAX_STMTS {
                    fail(K_LIMIT, 0);
                }
                stop_s = s_c[s];
                if s >= MAX_STMTS {
                    fail(K_LIMIT, 0);
                }
                stop_e = s_d[s];
                return 0;
            }
        } else if k == 1 {
            if s >= MAX_STMTS {
                fail(K_LIMIT, 0);
            }
            it_eval(s_b[s]);
            if stop != STOP_NONE {
                return 0;
            }
            if s >= MAX_STMTS {
                fail(K_LIMIT, 0);
            }
            pop(IS_LOC + s_a[s]);
        } else if k == 2 {
            if s >= MAX_STMTS {
                fail(K_LIMIT, 0);
            }
            it_eval(s_f[s]);
            if stop != STOP_NONE {
                return 0;
            }
            pop(IS_T0);
            if s >= MAX_STMTS {
                fail(K_LIMIT, 0);
            }
            if s_a[s] == 0 {
                scalar_key();
            } else {
                if s >= MAX_STMTS {
                    fail(K_LIMIT, 0);
                }
                map_key(s_c[s], s_d[s]);
            }
            if s >= MAX_STMTS {
                fail(K_LIMIT, 0);
            }
            st_get(IS_CUR, s_b[s], IS_K0, IS_K1);
            if s >= MAX_STMTS {
                fail(K_LIMIT, 0);
            }
            let aop = s_e[s];
            if aop == 0 {
                u_copy(IS_V, IS_T0);
            } else if aop == 1 {
                if u_add(IS_V, IS_CUR, IS_T0) {
                    stop = STOP_OVERFLOW;
                    return 0;
                }
            } else if u_sub(IS_V, IS_CUR, IS_T0) {
                stop = STOP_UNDERFLOW;
                return 0;
            }
            // A u128 cell holds at most 2^128 - 1: a write past it faults.
            if s >= MAX_STMTS {
                fail(K_LIMIT, 0);
            }
            let sb = s_b[s];
            if sb >= MAX_STATES {
                fail(K_LIMIT, 0);
            }
            if st_u128[sb] && (limb[IS_V * 4 + 2] | limb[IS_V * 4 + 3]) != 0 {
                stop = STOP_OVERFLOW;
                return 0;
            }
            if s >= MAX_STMTS {
                fail(K_LIMIT, 0);
            }
            journal(s_b[s]);
            if s >= MAX_STMTS {
                fail(K_LIMIT, 0);
            }
            st_put(s_b[s], IS_K0, IS_K1, IS_V);
        } else if k == 4 && s_b[s] == NIL {
            // a walk (lang3, parse.tl walk_stmt): the cursor (argument s_a)
            // the head cell s_wh's value, then the body and the cursor
            // NEXT[cursor] (s_wn) while it is not 0
            let ep = s_a[s];
            if ep >= IS_LOC - IS_ARG {
                fail(K_LIMIT, 0);
            }
            it_eval(s_wh[s]);
            if stop != STOP_NONE {
                return 0;
            }
            pop(IS_V);
            let n = 0;
            while n < IT_WALK_FUEL && jr_n < IT_WALK_JR && (limb[IS_V * 4] != 0 || limb[IS_V * 4 + 1] != 0 || limb[IS_V * 4 + 2] != 0 || limb[IS_V * 4 + 3] != 0) fuel IT_WALK_FUEL {
                let q = 0;
                while q < 4 fuel 4 {
                    limb[(IS_ARG + ep) * 4 + q] = limb[IS_V * 4 + q];
                    q = q + 1;
                }
                exec_block_d(dep - 1, s_c[s]);
                if stop != STOP_NONE {
                    return 0;
                }
                q = 0;
                while q < 4 fuel 4 {
                    limb[IS_K0 * 4 + q] = limb[(IS_ARG + ep) * 4 + q];
                    q = q + 1;
                }
                if st_kind[s_wn[s]] == 0 {
                    // a scalar NEXT the body set
                    u_zero(IS_K0);
                }
                u_zero(IS_K1);
                st_get(IS_V, s_wn[s], IS_K0, IS_K1);
                n = n + 1;
            }
            if limb[IS_V * 4] != 0 || limb[IS_V * 4 + 1] != 0 || limb[IS_V * 4 + 2] != 0 || limb[IS_V * 4 + 3] != 0 {
                let t = s_f[s];
                if t >= MAX_TOKS {
                    fail(K_LIMIT, 0);
                }
                stop = STOP_REVERT;
                stop_s = tk_s[t];
                stop_e = tk_e[t];
                return 0;
            }
        } else if k == 4 {
            // a for loop (lang3): the body once per element of the array
            // argument s_b (it_arr_set's), the element in argument s_a
            let ap = s_b[s];
            let ep = s_a[s];
            if ap >= MAX_PARAMS || ep >= IS_LOC - IS_ARG {
                fail(K_LIMIT, 0);
            }
            let n = it_alen[ap];
            let j = 0;
            while j < n fuel MAX_ALEN {
                if j >= MAX_ALEN {
                    fail(K_LIMIT, 0);
                }
                let src_w = ip_win(it_aptr[ap], n * 32, j * 32, 32);
                let q = 0;
                while q < 4 fuel 4 {
                    limb[(IS_ARG + ep) * 4 + q] = load64(src_w + q * 8);
                    q = q + 1;
                }
                exec_block_d(dep - 1, s_c[s]);
                if stop != STOP_NONE {
                    return 0;
                }
                j = j + 1;
            }
        } else {
            if s >= MAX_STMTS {
                fail(K_LIMIT, 0);
            }
            let c = it_eval_cond(s_a[s], s_b[s]);
            if stop != STOP_NONE {
                return 0;
            }
            if c {
                if s >= MAX_STMTS {
                    fail(K_LIMIT, 0);
                }
                exec_block_d(dep - 1, s_c[s]);
            } else {
                if s >= MAX_STMTS {
                    fail(K_LIMIT, 0);
                }
                exec_block_d(dep - 1, s_d[s]);
            }
            if stop != STOP_NONE {
                return 0;
            }
        }
        if s >= MAX_STMTS {
            fail(K_LIMIT, 0);
        }
        s = s_next[s];
        fk697 = fk697 + 1;
    }
    if fk697 >= MAX_STMTS {
        if s < MAX_STMTS {
            fail(K_LIMIT, 0);
        }
    }
    return 0;
}

// lang3 array arguments: parameter p's elements, it_alen[p] words of 4
// limbs (low first) at it_aptr[p], set by the caller (it_arr_set) before
// interp_call; an array it did not set is empty.
var it_aptr: [u64; MAX_PARAMS];
@range(1048577) var it_alen: [u64; MAX_PARAMS];

@total fn it_arr_set(p: u64, ptr: u64, n: u64) -> u64 {
    if p >= MAX_PARAMS || n > MAX_ALEN {
        fail(K_LIMIT, 0);
    }
    it_aptr[p] = ptr;
    it_alen[p] = n;
    return 0;
}

// Run operation op on the arguments in IS_ARG..: returns the stop code
// (STOP_NONE for ok), the revert name in stop_s..stop_e. The caller checks
// that address arguments fit in 160 bits and u64 arguments in 64
// (it_args_ok).
fn interp_call(op: u64) -> u64 {
    jr_n = 0;
    vs_n = 0;
    stop = STOP_NONE;
    let i = 0;
    while i < N_LOCALS fuel N_LOCALS {
        u_zero(IS_LOC + i);
        i = i + 1;
    }
    if op >= MAX_OPS {
        fail(K_LIMIT, 0);
    }
    exec_block(op_body[op]);
    if stop != STOP_NONE {
        rollback();
    }
    return stop;
}

// Whether the arguments in IS_ARG.. fit op's parameter types: an address
// at most 2^160 - 1, a u64 at most 2^64 - 1 (interp.rs asserts both).
fn it_args_ok(op: u64) -> u64 {
    if op >= MAX_OPS {
        fail(K_LIMIT, 0);
    }
    let p = 0;
    while p < op_np[op] && p < MAX_PARAMS fuel MAX_PARAMS {
        let t = it_pa_ty_at(op, p);
        if it_pa_role_at(op, p) != 0 {
            // an array (its elements the caller's) or a loop's element
            t = 1;
        }
        let a = (IS_ARG + p) * 4;
        if t == 0 && (limb[a + 3] != 0 || limb[a + 2] > 4294967295) {
            return 0;
        }
        if t == 2 && (limb[a + 3] | limb[a + 2] | limb[a + 1]) != 0 {
            return 0;
        }
        if t == 4 && (limb[a + 3] | limb[a + 2]) != 0 {
            return 0;
        }
        p = p + 1;
    }
    return 1;
}

// ---- invariants (over the integers, I512 slots 0.. as a stack) ----

// w slot d = the value of invariant expression id; 1 on overflow (None).
fn eval_inv(id: u64, d: u64) -> u64 {
    return eval_inv_d(MAX_EXPRS, id, d);
}

// Its depth: a child's id is below its parent's (parse.tl adds children
// first), so the recursion is at most MAX_EXPRS deep.
@rec(MAX_EXPRS) fn eval_inv_d(dep: u64, id: u64, d: u64) -> u64 {
    if dep == 0 {
        fail(K_LIMIT, 0);
    }
    if id >= MAX_EXPRS || d >= W_SLOTS {
        fail(K_LIMIT, 0);
    }
    let k = ek[id];
    if k == 0 {
        i_from_u256(d, id);
        return 0;
    }
    if k == 3 {
        scalar_key();
        st_get(IS_V, e_a[id], IS_K0, IS_K1);
        i_from_u256(d, IS_V);
        return 0;
    }
    if k == 7 {
        // sum(m): every entry of m added up (map_sum uses slot d + 1 too).
        return map_sum(d, e_a[id]);
    }
    if k == 4 {
        map_key(e_b[id], e_c[id]);
        st_get(IS_V, e_a[id], IS_K0, IS_K1);
        i_from_u256(d, IS_V);
        return 0;
    }
    if k == 8 {
        key_val(IS_K0, e_b[id]);
        return ksum(d, e_a[id], IS_K0);
    }
    if k == 9 || k == 10 {
        if eval_inv_d(dep - 1, e_a[id], d) {
            return 1;
        }
        if k == 9 {
            i_from_u256(d + 1, e_b[id]);
            return i_mul(d, d, d + 1);
        }
        if id >= MAX_EXPRS {
            fail(K_LIMIT, 0);
        }
        let cb = e_b[id];
        if cb >= U_LIMBS / 4 {
            fail(K_LIMIT, 0);
        }
        return i_div_floor(d, d, limb[cb * 4]);
    }
    if eval_inv_d(dep - 1, e_a[id], d) || eval_inv_d(dep - 1, e_b[id], d + 1) {
        return 1;
    }
    if k == 5 {
        return i_add(d, d, d + 1);
    }
    return i_sub(d, d, d + 1);
}

// w slot d = the sum of map m's cells.
fn map_sum(d: u64, m: u64) -> u64 {
    i_zero(d);
    let i = 0;
    while i < tab_cap && i < MAX_TAB fuel MAX_TAB {
        let e = ent(i);
        if load64(e) != 0 && load64(e + 8) == m {
            let j = 0;
            while j < 4 fuel 4 {
                limb[IS_V * 4 + j] = load64(e + 80 + j * 8);
                j = j + 1;
            }
            i_from_u256(d + 1, IS_V);
            i_add(d, d, d + 1);
        }
        i = i + 1;
    }
    return 0;
}

// w slot d = the sum of map2 m's present cells whose first key is limb slot
// key (KSum).
fn ksum(d: u64, m: u64, key: u64) -> u64 {
    i_zero(d);
    let i = 0;
    while i < tab_cap && i < MAX_TAB fuel MAX_TAB {
        let e = ent(i);
        if load64(e) != 0 && load64(e + 8) == m && load64(e + 16) == limb[key * 4] && load64(e + 24) == limb[key * 4 + 1] && load64(e + 32) == limb[key * 4 + 2] && load64(e + 40) == limb[key * 4 + 3] {
            let j = 0;
            while j < 4 fuel 4 {
                limb[IS_MT * 4 + j] = load64(e + 80 + j * 8);
                j = j + 1;
            }
            i_from_u256(d + 1, IS_MT);
            i_add(d, d, d + 1);
        }
        i = i + 1;
    }
    return 0;
}

// Whether invariant i's atoms hold (the bound variable, if any, in IS_BOUND).
fn inv_atoms_hold(i: u64) -> u64 {
    if i >= MAX_INVS {
        fail(K_LIMIT, 0);
    }
    let k = inv_a[i];
    while k < it_inv_end(i) && k < MAX_ATOMS fuel MAX_ATOMS {
        if eval_inv(a_y[k], 0) || eval_inv(a_z[k], 1) {
            return 0;
        }
        if !holds(a_x[k], i_cmp(0, 1)) {
            return 0;
        }
        k = k + 1;
    }
    return 1;
}

// A keyed invariant at every value its bound variable takes as a key of a
// present entry in expression id's maps (cells keyed by it, KSum over it):
// 0 when an instance fails.
fn inv_keyed_sites(i: u64, id: u64) -> u64 {
    return inv_keyed_sites_d(MAX_EXPRS, i, id);
}

// Its depth: a child's id is below its parent's (parse.tl adds children
// first), so the recursion is at most MAX_EXPRS deep.
@rec(MAX_EXPRS) fn inv_keyed_sites_d(dep: u64, i: u64, id: u64) -> u64 {
    if dep == 0 {
        fail(K_LIMIT, 0);
    }
    if id >= MAX_EXPRS {
        fail(K_LIMIT, 0);
    }
    let k = ek[id];
    let st = NIL;
    let pos = 0;
    if k == 4 && e_b[id] == KEY_BOUND {
        st = e_a[id];
    } else if k == 4 && e_c[id] == KEY_BOUND {
        if id >= MAX_EXPRS {
            fail(K_LIMIT, 0);
        }
        st = e_a[id];
        pos = 1;
    } else if k == 8 && e_b[id] == KEY_BOUND {
        if id >= MAX_EXPRS {
            fail(K_LIMIT, 0);
        }
        st = e_a[id];
    }
    if st != NIL {
        let n = 0;
        while n < tab_cap && n < MAX_TAB fuel MAX_TAB {
            let e = ent(n);
            if load64(e) != 0 && load64(e + 8) == st {
                let j = 0;
                while j < 4 fuel 4 {
                    limb[IS_BOUND * 4 + j] = load64(e + 16 + pos * 32 + j * 8);
                    j = j + 1;
                }
                if !inv_atoms_hold(i) {
                    return 0;
                }
            }
            n = n + 1;
        }
    }
    if k >= 5 && k != 7 && k != 8 {
        if !inv_keyed_sites_d(dep - 1, i, e_a[id]) {
            return 0;
        }
        if k == 5 || k == 6 {
            return inv_keyed_sites_d(dep - 1, i, e_b[id]);
        }
    }
    return 1;
}

// A keyed invariant (inv_kind 2) holds for every value of its variable: the
// zero default and every key of a present entry its condition reads.
fn inv_keyed_hold(i: u64) -> u64 {
    u_zero(IS_BOUND);
    if !inv_atoms_hold(i) {
        return 0;
    }
    let k = inv_a[i];
    while k < it_inv_end(i) && k < MAX_ATOMS fuel MAX_ATOMS {
        if !inv_keyed_sites(i, a_y[k]) || !inv_keyed_sites(i, a_z[k]) {
            return 0;
        }
        k = k + 1;
    }
    return 1;
}

// The index of the first invariant that fails, or NIL (check_invariants).
fn it_check_invariants() -> u64 {
    let i = 0;
    while i < n_invs fuel MAX_INVS {
        let h = 1;
        if inv_kind[i] == 1 {
            map_sum(0, inv_a[i]);
            scalar_key();
            st_get(IS_V, inv_b[i], IS_K0, IS_K1);
            i_from_u256(2, IS_V);
            h = i_cmp(0, 2) == 1;
        } else if inv_kind[i] == 2 {
            h = inv_keyed_hold(i);
        } else if inv_kind[i] >= 3 {
            h = 1; // a step invariant is about one op's transition (check.tl)
        } else {
            h = inv_atoms_hold(i);
        }
        if !h {
            return i;
        }
        i = i + 1;
    }
    return NIL;
}

// ---- state digest ----

// The number of nonzero cells.
fn st_count() -> u64 {
    let n = 0;
    let i = 0;
    while i < tab_cap && i < MAX_TAB && n < MAX_TAB fuel MAX_TAB {
        let e = ent(i);
        if load64(e) != 0 && (load64(e + 80) | load64(e + 88) | load64(e + 96) | load64(e + 104)) != 0 {
            n = n + 1;
        }
        i = i + 1;
    }
    return n;
}

// The wrapping sum over nonzero cells of FNV-1a over the words (variable,
// k0 limbs, k1 limbs, value limbs): independent of table order.
fn st_hash() -> u64 {
    let total = 0;
    let i = 0;
    while i < tab_cap && i < MAX_TAB fuel MAX_TAB {
        let e = ent(i);
        if load64(e) != 0 && (load64(e + 80) | load64(e + 88) | load64(e + 96) | load64(e + 104)) != 0 {
            let h = FNV_OFF;
            let j = 1;
            while j < ENT_WORDS fuel ENT_WORDS {
                h = mix(h, load64(e + j * 8));
                j = j + 1;
            }
            total = wadd(total, h);
        }
        i = i + 1;
    }
    return total;
}

// inv_a[i] + inv_b[i], the end of invariant i's atoms (both at most
// MAX_ATOMS on any parse), in a form the checks bound.
@total fn it_inv_end(i: u64) -> u64 {
    if i >= MAX_INVS {
        fail(K_LIMIT, 0);
    }
    let a = inv_a[i];
    let b = inv_b[i];
    if a > MAX_ATOMS || b > MAX_ATOMS {
        fail(K_LIMIT, 0);
    }
    return a + b;
}

// pa_ty[op_p0[op] + k], with the checks' bounds on both indexes.
@total fn it_pa_role_at(op: u64, k: u64) -> u64 {
    if op >= MAX_OPS || k >= MAX_ALL_PARAMS {
        fail(K_LIMIT, 0);
    }
    let b = op_p0[op];
    if b >= MAX_ALL_PARAMS {
        fail(K_LIMIT, 0);
    }
    let j = b + k;
    if j >= MAX_ALL_PARAMS {
        fail(K_LIMIT, 0);
    }
    return pa_role[j];
}

@total fn it_pa_ty_at(op: u64, k: u64) -> u64 {
    if op >= MAX_OPS || k >= MAX_ALL_PARAMS {
        fail(K_LIMIT, 0);
    }
    let b = op_p0[op];
    if b >= MAX_ALL_PARAMS {
        fail(K_LIMIT, 0);
    }
    let j = b + k;
    if j >= MAX_ALL_PARAMS {
        fail(K_LIMIT, 0);
    }
    return pa_ty[j];
}
@halts("the compiler: a bad program or a full table stops it with its error code");
