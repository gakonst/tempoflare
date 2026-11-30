// tvx terms: hash-consed u64 terms and predicates (prefix tvt_), shared by
// the source side (src.tl) and the x86 side (x86s.tl) of tvx, tl0c's
// translation validator. A term is an id (u64) into global arrays (kind,
// a, b, c). Terms are normalized so both sides meet: constants fold;
// + - * by constants and shifts left by constants are canonical linear
// forms mod 2^64 (sum of coeff*atom in atom id order, plus a constant), so
// x*2 == x<<1 == x+x and x-c == x+(-c); NOT x is -1-x and NEG x is -x;
// commutative operands are ordered by id. Predicates are terms too:
// ULT(a,b), EQ(d) (d == 0 for a linear d, its sign normalized), CADD(a,b)
// (a+b >= 2^64), CMUL(a,b) (the high half of a*b != 0) and NOTP(p).
// Ids 0 and 1 are the false and true predicates. The table resets per
// function (tvt_reset); when it is full tvt_ovf is set and the caller
// reports the function as skipped.

const TVT_N = 1048576;
const TVT_HT = 2097152;
const TVT_HMASK = 2097151;

// kinds
const TVK_PF = 1;      // predicate false (id 0)
const TVK_PT = 2;      // predicate true (id 1)
const TVK_CONST = 3;   // a = value
const TVK_VAR = 4;     // a = class (TVV_*), b, c = its indexes
const TVK_LIN = 5;     // a = coeff, b = atom, c = rest (LIN or CONST); atom ids increase along the chain
const TVK_MUL = 6;     // a * b, both non-constant (a <= b)
const TVK_AND = 7;     // commutative, a <= b
const TVK_OR = 8;
const TVK_XOR = 9;
const TVK_SHL = 10;    // a << b, b not constant (by a constant: linear)
const TVK_SHR = 11;
const TVK_SAR = 12;
const TVK_UDIV = 13;
const TVK_UREM = 14;
const TVK_MULHI = 15;  // commutative
const TVK_ROTL = 16;
const TVK_ROTR = 17;
const TVK_BSWAP = 18;
const TVK_BOOL = 19;   // a = predicate: 1 if it holds else 0
const TVK_ULT = 20;    // predicate a < b
const TVK_EQ = 21;     // predicate a == 0 (a linear, leading coeff normalized)
const TVK_CADD = 22;   // predicate a + b >= 2^64 (a <= b)
const TVK_CMUL = 23;   // predicate high half of a * b != 0 (a <= b)
const TVK_NOTP = 24;   // predicate: not a
const TVK_SLT = 25;    // predicate a < b signed

// VAR classes
const TVV_PARAM = 1;   // b = parameter index k (0-based, non-ghost)
const TVV_DEPTH = 2;   // the r10 call depth at entry
const TVV_LOAD = 3;    // b = epoch, c = addr term; size in tvt_vsz
const TVV_CALLRES = 4; // b = n (the n-th opaque call or syscall on the path)
const TVV_HAVOC = 5;   // b = side, c = n: a fresh unknown (a clobbered register)
const TVV_GLOBAL = 6;  // reserved

var tvt_kd: [u8; TVT_N];
var tvt_a: [u64; TVT_N];
var tvt_b: [u64; TVT_N];
var tvt_c: [u64; TVT_N];
var tvt_ht: [u64; TVT_HT];
var tvt_hg: [u64; TVT_HT];
var tvt_gen: u64;
var tvt_n: u64;
var tvt_ovf: u64;

const TVT_MAXK = 18446744073709551615;

// Start a fresh table (per function).
fn tvt_reset() -> u64 {
    tvt_gen = wadd(tvt_gen, 1);
    tvt_n = 0;
    tvt_ovf = 0;
    tvt_node(TVK_PF, 0, 0, 0);
    tvt_node(TVK_PT, 0, 0, 0);
    return 0;
}

@total fn tvt_kind(t: u64) -> u64 {
    if t >= TVT_N {
        return 0;
    }
    return tvt_kd[t];
}

@total fn tvt_ta(t: u64) -> u64 {
    if t >= TVT_N {
        return 0;
    }
    return tvt_a[t];
}

@total fn tvt_tb(t: u64) -> u64 {
    if t >= TVT_N {
        return 0;
    }
    return tvt_b[t];
}

@total fn tvt_tc(t: u64) -> u64 {
    if t >= TVT_N {
        return 0;
    }
    return tvt_c[t];
}

// The term (k, a, b, c), hash-consed.
fn tvt_node(k: u64, a: u64, b: u64, c: u64) -> u64 {
    let h = wmul(wadd(k, 0x9e3779b97f4a7c15), 0xff51afd7ed558ccd);
    h = wmul(wadd(h, a), 0xc4ceb9fe1a85ec53);
    h = wmul(wadd(h, b), 0x9e3779b97f4a7c15);
    h = wmul(wadd(h, c), 0xff51afd7ed558ccd);
    let i = (h >> 40) & TVT_HMASK;
    let q = 0;
    while q < 4096 fuel 4096 {
        if tvt_hg[i] != tvt_gen {
            let n = tvt_n;
            if n >= TVT_N - 1 {
                tvt_ovf = 1;
                return 0;
            }
            tvt_kd[n] = k & 255;
            tvt_a[n] = a;
            tvt_b[n] = b;
            tvt_c[n] = c;
            tvt_hg[i] = tvt_gen;
            tvt_ht[i] = n;
            tvt_n = n + 1;
            return n;
        }
        let n = tvt_ht[i];
        if n < TVT_N && tvt_kd[n] == (k & 255) && tvt_a[n] == a && tvt_b[n] == b && tvt_c[n] == c {
            return n;
        }
        i = (i + 1) & TVT_HMASK;
        q = q + 1;
    }
    tvt_ovf = 1;
    return 0;
}

// ---- constructors ----

fn tvt_k(v: u64) -> u64 {
    return tvt_node(TVK_CONST, v, 0, 0);
}

@total fn tvt_isk(t: u64) -> u64 {
    return tvt_kind(t) == TVK_CONST;
}

// The value of constant t (0 if t is not a constant).
@total fn tvt_kval(t: u64) -> u64 {
    if tvt_kind(t) == TVK_CONST {
        return tvt_ta(t);
    }
    return 0;
}

@total fn tvt_ispred(t: u64) -> u64 {
    let k = tvt_kind(t);
    return k == TVK_PF || k == TVK_PT || (k >= TVK_ULT && k <= TVK_SLT);
}

fn tvt_var(cls: u64, x: u64, y: u64) -> u64 {
    return tvt_node(TVK_VAR, cls, x, y);
}

// Parameter k (0-based, counting non-ghost parameters) of the function.
fn tvt_param(k: u64) -> u64 {
    return tvt_var(TVV_PARAM, k, 0);
}

// The call depth (r10) at entry.
fn tvt_depth0() -> u64 {
    return tvt_var(TVV_DEPTH, 0, 0);
}

// The unknown a load of size bytes at address term addr reads at memory
// epoch e (the size is folded into the class index: b = e * 16 + size).
fn tvt_loadvar(e: u64, addr: u64, size: u64) -> u64 {
    return tvt_var(TVV_LOAD, wadd(wmul(e, 16), size & 15), addr);
}

// The result of the n-th opaque call or syscall on the path.
fn tvt_callres(n: u64) -> u64 {
    return tvt_var(TVV_CALLRES, n, 0);
}

// A fresh unknown of side s, number n (a clobbered register).
fn tvt_havoc(s: u64, n: u64) -> u64 {
    return tvt_var(TVV_HAVOC, s, n);
}

// ---- linear forms ----
// Scratch: two decoded forms and the merge.
const TVT_LMAX = 64;
const TVT_LMAX1 = 65;
const TVT_LMAX2 = 130;
var tvl_c0: [u64; TVT_LMAX];
var tvl_t0: [u64; TVT_LMAX];
var tvl_c1: [u64; TVT_LMAX];
var tvl_t1: [u64; TVT_LMAX];
var tvl_c2: [u64; TVT_LMAX];
var tvl_t2: [u64; TVT_LMAX];
var tvl_n0: u64;
var tvl_n1: u64;
var tvl_n2: u64;
var tvl_k0: u64;
var tvl_k1: u64;

// Decode t into scratch w (0 or 1): atoms with coefficients and the
// constant. 1 if it does not fit.
fn tvt_ldec(t: u64, w: u64) -> u64 {
    let n = 0;
    let k = 0;
    let x = t;
    let q = 0;
    while q < TVT_LMAX1 fuel TVT_LMAX1 {
        let kd = tvt_kind(x);
        if kd == TVK_CONST {
            k = tvt_ta(x);
            break;
        }
        if n >= TVT_LMAX {
            return 1;
        }
        if kd == TVK_LIN {
            if w == 0 {
                tvl_c0[n] = tvt_ta(x);
                tvl_t0[n] = tvt_tb(x);
            } else {
                tvl_c1[n] = tvt_ta(x);
                tvl_t1[n] = tvt_tb(x);
            }
            n = n + 1;
            x = tvt_tc(x);
        } else {
            if w == 0 {
                tvl_c0[n] = 1;
                tvl_t0[n] = x;
            } else {
                tvl_c1[n] = 1;
                tvl_t1[n] = x;
            }
            n = n + 1;
            break;
        }
        q = q + 1;
    }
    if w == 0 {
        tvl_n0 = n;
        tvl_k0 = k;
    } else {
        tvl_n1 = n;
        tvl_k1 = k;
    }
    return 0;
}

// Build the form in scratch 2 with constant k.
fn tvt_lbuild(k: u64) -> u64 {
    let n = tvl_n2;
    if n > TVT_LMAX {
        return 0;
    }
    if n == 0 {
        return tvt_k(k);
    }
    if n == 1 && k == 0 && tvl_c2[0] == 1 {
        return tvl_t2[0];
    }
    let r = tvt_k(k);
    let i = n;
    while i > 0 fuel TVT_LMAX {
        i = i - 1;
        r = tvt_node(TVK_LIN, tvl_c2[i], tvl_t2[i], r);
    }
    return r;
}

// a*ca + b*cb as a linear form.
fn tvt_lcomb(a: u64, ca: u64, b: u64, cb: u64) -> u64 {
    if tvt_ldec(a, 0) != 0 || tvt_ldec(b, 1) != 0 {
        tvt_ovf = 1;
        return 0;
    }
    let i = 0;
    let j = 0;
    let n = 0;
    let q = 0;
    while q < TVT_LMAX2 fuel TVT_LMAX2 {
        q = q + 1;
        if i >= tvl_n0 && j >= tvl_n1 {
            break;
        }
        if n >= TVT_LMAX || i > TVT_LMAX || j > TVT_LMAX {
            tvt_ovf = 1;
            return 0;
        }
        let ti = TVT_MAXK;
        let tj = TVT_MAXK;
        if i < tvl_n0 && i < TVT_LMAX {
            ti = tvl_t0[i];
        }
        if j < tvl_n1 && j < TVT_LMAX {
            tj = tvl_t1[j];
        }
        let c = 0;
        let t = 0;
        if ti < tj {
            c = wmul(tvl_c0[i & 63], ca);
            t = ti;
            i = i + 1;
        } else if tj < ti {
            c = wmul(tvl_c1[j & 63], cb);
            t = tj;
            j = j + 1;
        } else {
            c = wadd(wmul(tvl_c0[i & 63], ca), wmul(tvl_c1[j & 63], cb));
            t = ti;
            i = i + 1;
            j = j + 1;
        }
        if c != 0 {
            tvl_c2[n] = c;
            tvl_t2[n] = t;
            n = n + 1;
        }
    }
    tvl_n2 = n;
    return tvt_lbuild(wadd(wmul(tvl_k0, ca), wmul(tvl_k1, cb)));
}

fn tvt_add(a: u64, b: u64) -> u64 {
    if tvt_isk(a) && tvt_isk(b) {
        return tvt_k(wadd(tvt_ta(a), tvt_ta(b)));
    }
    return tvt_lcomb(a, 1, b, 1);
}

fn tvt_sub(a: u64, b: u64) -> u64 {
    if tvt_isk(a) && tvt_isk(b) {
        return tvt_k(wsub(tvt_ta(a), tvt_ta(b)));
    }
    return tvt_lcomb(a, 1, b, TVT_MAXK);
}

fn tvt_neg(a: u64) -> u64 {
    return tvt_lcomb(a, TVT_MAXK, tvt_k(0), 0);
}

// ~a = -1 - a
fn tvt_not(a: u64) -> u64 {
    return tvt_lcomb(a, TVT_MAXK, tvt_k(TVT_MAXK), 1);
}

// a * c for a constant c.
fn tvt_scale(a: u64, c: u64) -> u64 {
    return tvt_lcomb(a, c, tvt_k(0), 0);
}

fn tvt_c2(k: u64, a: u64, b: u64) -> u64 {
    if a > b {
        return tvt_node(k, b, a, 0);
    }
    return tvt_node(k, a, b, 0);
}

fn tvt_mul(a: u64, b: u64) -> u64 {
    if tvt_isk(a) {
        return tvt_scale(b, tvt_ta(a));
    }
    if tvt_isk(b) {
        return tvt_scale(a, tvt_ta(b));
    }
    return tvt_c2(TVK_MUL, a, b);
}

fn tvt_and(a: u64, b: u64) -> u64 {
    if tvt_isk(a) && tvt_isk(b) {
        return tvt_k(tvt_ta(a) & tvt_ta(b));
    }
    if a == b {
        return a;
    }
    if tvt_isk(a) {
        let t = a;
        a = b;
        b = t;
    }
    if tvt_isk(b) {
        let m = tvt_ta(b);
        if m == 0 {
            return tvt_k(0);
        }
        if m == TVT_MAXK {
            return a;
        }
        // BOOL & 1
        if tvt_kind(a) == TVK_BOOL && (m & 1) == 1 {
            return a;
        }
        // (x & m1) & m
        if tvt_kind(a) == TVK_AND && tvt_isk(tvt_tb(a)) {
            let m2 = tvt_ta(tvt_tb(a)) & m;
            if m2 == 0 {
                return tvt_k(0);
            }
            return tvt_node(TVK_AND, tvt_ta(a), tvt_k(m2), 0);
        }
        return tvt_node(TVK_AND, a, b, 0);
    }
    return tvt_c2(TVK_AND, a, b);
}

// (x << k) op (x >> (64 - k)) for op | or ^: rotl(x, k) (tl0c t0_rot_at);
// 0 when a, b are not such a pair.
fn tvt_rotpair(a: u64, b: u64) -> u64 {
    if tvt_kind(a) != TVK_LIN || tvt_kind(b) != TVK_SHR {
        return 0;
    }
    let r = tvt_tc(a);
    if tvt_isk(r) == 0 || tvt_kval(r) != 0 || tvt_tb(a) != tvt_ta(b) || tvt_isk(tvt_tb(b)) == 0 {
        return 0;
    }
    let c = tvt_ta(a);
    let sh = tvt_kval(tvt_tb(b));
    if sh < 1 || sh > 63 {
        return 0;
    }
    if c != (1 << (64 - sh)) {
        return 0;
    }
    return tvt_rotl(tvt_ta(b), tvt_k(64 - sh));
}

fn tvt_or(a: u64, b: u64) -> u64 {
    if tvt_isk(a) && tvt_isk(b) {
        return tvt_k(tvt_ta(a) | tvt_ta(b));
    }
    if a == b {
        return a;
    }
    if tvt_isk(a) {
        let t = a;
        a = b;
        b = t;
    }
    if tvt_isk(b) {
        if tvt_ta(b) == 0 {
            return a;
        }
        if tvt_ta(b) == TVT_MAXK {
            return b;
        }
        return tvt_node(TVK_OR, a, b, 0);
    }
    let rp = tvt_rotpair(a, b);
    if rp == 0 {
        rp = tvt_rotpair(b, a);
    }
    if rp != 0 {
        return rp;
    }
    return tvt_c2(TVK_OR, a, b);
}

fn tvt_xor(a: u64, b: u64) -> u64 {
    if tvt_isk(a) && tvt_isk(b) {
        return tvt_k(tvt_ta(a) ^ tvt_ta(b));
    }
    if a == b {
        return tvt_k(0);
    }
    if tvt_isk(a) {
        let t = a;
        a = b;
        b = t;
    }
    if tvt_isk(b) {
        if tvt_ta(b) == 0 {
            return a;
        }
        if tvt_ta(b) == TVT_MAXK {
            return tvt_not(a);
        }
        // BOOL(p) ^ 1 = BOOL(not p)
        if tvt_ta(b) == 1 && tvt_kind(a) == TVK_BOOL {
            return tvt_bool(tvt_notp(tvt_ta(a)));
        }
        return tvt_node(TVK_XOR, a, b, 0);
    }
    let rp = tvt_rotpair(a, b);
    if rp == 0 {
        rp = tvt_rotpair(b, a);
    }
    if rp != 0 {
        return rp;
    }
    return tvt_c2(TVK_XOR, a, b);
}

// A shift or rotate count is taken mod 64 (TVK_SHL, SHR, SAR, ROTL, ROTR
// shift by b mod 64): a mask of b with its low 6 bits set changes nothing.
fn tvt_cnt(b: u64) -> u64 {
    if tvt_kind(b) == TVK_AND && tvt_isk(tvt_tb(b)) && (tvt_kval(tvt_tb(b)) & 63) == 63 {
        return tvt_ta(b);
    }
    return b;
}

// a << b (wrapping; the caller checks b < 64 where the source traps)
fn tvt_shl(a: u64, b0: u64) -> u64 {
    let b = tvt_cnt(b0);
    if tvt_isk(b) {
        let s = tvt_ta(b) & 63;
        return tvt_scale(a, 1 << s);
    }
    return tvt_node(TVK_SHL, a, b, 0);
}

fn tvt_shr(a: u64, b0: u64) -> u64 {
    let b = tvt_cnt(b0);
    if tvt_isk(b) {
        let s = tvt_ta(b);
        if s == 0 {
            return a;
        }
        if s <= 63 && tvt_isk(a) {
            return tvt_k(tvt_ta(a) >> s);
        }
        // tl0c's division by a constant (tvx/intr.tl)
        let mg = tvi_shr_magic(a, s);
        if mg != TVI_NOM {
            return mg;
        }
        if s <= 63 && tvt_kind(a) == TVK_BOOL {
            return tvt_k(0);
        }
    }
    return tvt_node(TVK_SHR, a, b, 0);
}

fn tvt_sar(a: u64, b0: u64) -> u64 {
    let b = tvt_cnt(b0);
    if tvt_isk(b) && tvt_ta(b) == 0 {
        return a;
    }
    let sb = tvt_ta(b);
    if tvt_isk(a) && tvt_isk(b) && sb <= 63 {
        return tvt_k(sar(tvt_ta(a), sb));
    }
    return tvt_node(TVK_SAR, a, b, 0);
}

fn tvt_udiv(a: u64, b: u64) -> u64 {
    let db = tvt_ta(b);
    if tvt_isk(a) && tvt_isk(b) && db != 0 {
        return tvt_k(tvt_ta(a) / db);
    }
    if tvt_isk(b) && db != 0 && (db & (db - 1)) == 0 {
        // a / 2^k is a >> k
        let k = 0;
        while k < 63 && (1 << k) != db fuel 64 {
            k = k + 1;
        }
        return tvt_shr(a, tvt_k(k));
    }
    return tvt_node(TVK_UDIV, a, b, 0);
}

fn tvt_urem(a: u64, b: u64) -> u64 {
    let db = tvt_ta(b);
    if tvt_isk(a) && tvt_isk(b) && db != 0 {
        return tvt_k(tvt_ta(a) % db);
    }
    if tvt_isk(b) && db != 0 && (db & (db - 1)) == 0 {
        // a % 2^k is a & (2^k - 1)
        return tvt_and(a, tvt_k(db - 1));
    }
    if tvt_isk(b) && db != 0 {
        // a % d is a - d * (a / d) (tvx/intr.tl)
        return tvt_sub(a, tvt_scale(tvt_udiv(a, b), db));
    }
    return tvt_node(TVK_UREM, a, b, 0);
}

fn tvt_mulhi(a: u64, b: u64) -> u64 {
    if tvt_isk(a) && tvt_isk(b) {
        return tvt_k(mulhi(tvt_ta(a), tvt_ta(b)));
    }
    if (tvt_isk(a) && tvt_ta(a) <= 1) || (tvt_isk(b) && tvt_ta(b) <= 1) {
        return tvt_k(0);
    }
    return tvt_c2(TVK_MULHI, a, b);
}

fn tvt_rotl(a: u64, b: u64) -> u64 {
    if tvt_isk(b) && (tvt_ta(b) & 63) == 0 {
        return a;
    }
    if tvt_isk(a) && tvt_isk(b) {
        return tvt_k(rotl(tvt_ta(a), tvt_ta(b) & 63));
    }
    if tvt_isk(b) {
        return tvt_node(TVK_ROTL, a, tvt_k(tvt_ta(b) & 63), 0);
    }
    return tvt_node(TVK_ROTL, a, b, 0);
}

// rotr by k is rotl by 64 - k (mod 64)
fn tvt_rotr(a: u64, b: u64) -> u64 {
    if tvt_isk(b) {
        return tvt_rotl(a, tvt_k(wsub(64, tvt_ta(b)) & 63));
    }
    return tvt_node(TVK_ROTR, a, b, 0);
}

fn tvt_bswap(a: u64) -> u64 {
    if tvt_isk(a) {
        return tvt_k(bswap(tvt_ta(a)));
    }
    if tvt_kind(a) == TVK_BSWAP {
        return tvt_ta(a);
    }
    return tvt_node(TVK_BSWAP, a, 0, 0);
}

// a & 0xffffffff (a 32-bit mov or load)
fn tvt_zx32(a: u64) -> u64 {
    return tvt_and(a, tvt_k(0xffffffff));
}

fn tvt_zx8(a: u64) -> u64 {
    return tvt_and(a, tvt_k(0xff));
}

// ---- predicates ----

fn tvt_pk(v: u64) -> u64 {
    if v != 0 {
        return 1;
    }
    return 0;
}

fn tvt_notp(p: u64) -> u64 {
    if p == 0 {
        return 1;
    }
    if p == 1 {
        return 0;
    }
    if tvt_kind(p) == TVK_NOTP {
        return tvt_ta(p);
    }
    return tvt_node(TVK_NOTP, p, 0, 0);
}

// 1 if p is a negation (NOTP); its base is tvt_pbase(p).
@total fn tvt_isneg(p: u64) -> u64 {
    return tvt_kind(p) == TVK_NOTP;
}

@total fn tvt_pbase(p: u64) -> u64 {
    if tvt_kind(p) == TVK_NOTP {
        return tvt_ta(p);
    }
    return p;
}

// BOOL(p): 1 if p holds else 0
fn tvt_bool(p: u64) -> u64 {
    if p == 0 {
        return tvt_k(0);
    }
    if p == 1 {
        return tvt_k(1);
    }
    return tvt_node(TVK_BOOL, p, 0, 0);
}

// The leading coefficient of linear d is "negative" (> 2^63)?
fn tvt_lneg(d: u64) -> u64 {
    if tvt_kind(d) == TVK_LIN {
        return tvt_ta(d) > 0x8000000000000000;
    }
    return 0;
}

// a == b
fn tvt_eq(a: u64, b: u64) -> u64 {
    if a == b {
        return 1;
    }
    let d = tvt_sub(a, b);
    if tvt_isk(d) {
        return tvt_pk(tvt_ta(d) == 0);
    }
    if tvt_lneg(d) {
        d = tvt_neg(d);
    }
    // c * BOOL(p) + k == 0
    if tvt_kind(d) == TVK_LIN && tvt_kind(tvt_tb(d)) == TVK_BOOL && tvt_isk(tvt_tc(d)) {
        let c = tvt_ta(d);
        let k = tvt_ta(tvt_tc(d));
        let p = tvt_ta(tvt_tb(d));
        if k == 0 {
            return tvt_notp(p);
        }
        if wadd(c, k) == 0 {
            return p;
        }
        return 0;
    }
    if tvt_kind(d) == TVK_BOOL {
        return tvt_notp(tvt_ta(d));
    }
    // mulhi(a, b) == 0 is not cmul(a, b) (mul's CF)
    if tvt_kind(d) == TVK_MULHI {
        let ma = tvt_ta(d);
        let mb = tvt_tb(d);
        if tvt_isk(ma) == 0 && tvt_isk(mb) == 0 {
            return tvt_notp(tvt_node(TVK_CMUL, ma, mb, 0));
        }
        let x = ma;
        let c = tvt_kval(mb);
        if tvt_isk(ma) {
            x = mb;
            c = tvt_kval(ma);
        }
        if c >= 2 && tvt_kind(x) != TVK_BOOL {
            return tvt_node(TVK_ULT, x, tvt_k(TVT_MAXK / c + 1), 0);
        }
    }
    // x >> s == 0 is x < 2^s
    if tvt_kind(d) == TVK_SHR && tvt_isk(tvt_tb(d)) {
        let sh = tvt_kval(tvt_tb(d));
        let x = tvt_ta(d);
        if sh >= 1 && sh <= 63 && tvt_isk(x) == 0 && tvt_kind(x) != TVK_BOOL {
            return tvt_node(TVK_ULT, x, tvt_k(1 << sh), 0);
        }
    }
    return tvt_node(TVK_EQ, d, 0, 0);
}

fn tvt_ne(a: u64, b: u64) -> u64 {
    return tvt_notp(tvt_eq(a, b));
}

// a < b (unsigned)
fn tvt_ult(a: u64, b: u64) -> u64 {
    if a == b {
        return 0;
    }
    if tvt_isk(a) && tvt_isk(b) {
        return tvt_pk(tvt_ta(a) < tvt_ta(b));
    }
    if tvt_isk(b) {
        let v = tvt_ta(b);
        if v == 0 {
            return 0;
        }
        if v == 1 {
            return tvt_eq(a, tvt_k(0));
        }
    }
    if tvt_isk(a) {
        let v = tvt_ta(a);
        if v == TVT_MAXK {
            return 0;
        }
        // k < b is not b < k + 1: constants on the right
        if v == 0 {
            return tvt_ne(b, tvt_k(0));
        }
        if tvt_kind(b) == TVK_BOOL {
            return 0;
        }
        // tl0c's divisibility test (tvx/intr.tl)
        let dv = tvi_divtest(b, v);
        if dv != TVI_NOM {
            return dv;
        }
        return tvt_notp(tvt_node(TVK_ULT, b, tvt_k(v + 1), 0));
    }
    if tvt_kind(a) == TVK_BOOL && tvt_isk(b) {
        return tvt_pk(tvt_ta(b) > 1);
    }
    return tvt_node(TVK_ULT, a, b, 0);
}

fn tvt_ule(a: u64, b: u64) -> u64 {
    return tvt_notp(tvt_ult(b, a));
}

fn tvt_ugt(a: u64, b: u64) -> u64 {
    return tvt_ult(b, a);
}

fn tvt_uge(a: u64, b: u64) -> u64 {
    return tvt_notp(tvt_ult(a, b));
}

// a < b signed
fn tvt_slt(a: u64, b: u64) -> u64 {
    if a == b {
        return 0;
    }
    if tvt_isk(a) && tvt_isk(b) {
        return tvt_pk(slt(tvt_ta(a), tvt_ta(b)));
    }
    return tvt_node(TVK_SLT, a, b, 0);
}

// a + b carries out of 64 bits
fn tvt_cadd(a: u64, b: u64) -> u64 {
    if tvt_isk(a) && tvt_isk(b) {
        return tvt_pk(wadd(tvt_ta(a), tvt_ta(b)) < tvt_ta(a));
    }
    if tvt_isk(a) && tvt_ta(a) == 0 {
        return 0;
    }
    if tvt_isk(b) && tvt_ta(b) == 0 {
        return 0;
    }
    // x + c carries iff x >= 2^64 - c, i.e. not x < -c
    if tvt_isk(b) {
        return tvt_notp(tvt_ult(a, tvt_k(wsub(0, tvt_ta(b)))));
    }
    if tvt_isk(a) {
        return tvt_notp(tvt_ult(b, tvt_k(wsub(0, tvt_ta(a)))));
    }
    if a > b {
        return tvt_node(TVK_CADD, b, a, 0);
    }
    return tvt_node(TVK_CADD, a, b, 0);
}

// a - b borrows: a < b
fn tvt_csub(a: u64, b: u64) -> u64 {
    return tvt_ult(a, b);
}

// a * b overflows 64 bits
fn tvt_cmul(a: u64, b: u64) -> u64 {
    if tvt_isk(a) && tvt_isk(b) {
        return tvt_pk(mulhi(tvt_ta(a), tvt_ta(b)) != 0);
    }
    if (tvt_isk(a) && tvt_ta(a) <= 1) || (tvt_isk(b) && tvt_ta(b) <= 1) {
        return 0;
    }
    // x * c overflows iff x > (2^64-1)/c
    let kb = tvt_ta(b);
    let ka = tvt_ta(a);
    if tvt_isk(b) && kb != 0 {
        return tvt_ult(tvt_k(TVT_MAXK / kb), a);
    }
    if tvt_isk(a) && ka != 0 {
        return tvt_ult(tvt_k(TVT_MAXK / ka), b);
    }
    if a > b {
        return tvt_node(TVK_CMUL, b, a, 0);
    }
    return tvt_node(TVK_CMUL, a, b, 0);
}

// The source's checked shift: count > 63 traps.
fn tvt_shbad(b: u64) -> u64 {
    return tvt_ult(tvt_k(63), b);
}


// ---- printing (tvx -v) ----

var tvt_knames: [u8; 160] = "?|F|T|k|v|lin|mul|and|or|xor|shl|shr|sar|div|rem|mulhi|rotl|rotr|bswap|bool|ult|eq|cadd|cmul|not|slt|";

fn tvt_putkind(k: u64) -> u64 {
    let n = 0;
    let i = 0;
    while i < 160 fuel 160 {
        let c = tvt_knames[i];
        if c == 0 {
            return 0;
        }
        if c == '|' {
            n = wadd(n, 1);
            if n > k {
                return 0;
            }
        } else if n == k {
            put(c);
        }
        i = i + 1;
    }
    return 0;
}

fn tvt_puthex(v: u64) -> u64 {
    put('0');
    put('x');
    let i = 0;
    let started = 0;
    while i < 16 fuel 16 {
        let d = (v >> (60 - 4 * i)) & 15;
        if d != 0 || started || i == 15 {
            started = 1;
            if d < 10 {
                put('0' + d);
            } else {
                put('a' + d - 10);
            }
        }
        i = i + 1;
    }
    return 0;
}

@rec(10) fn tvt_put(dep: u64, t: u64) -> u64 {
    let k = tvt_kind(t);
    if k == TVK_PF || k == TVK_PT || k == 0 {
        tvt_putkind(k);
        return 0;
    }
    if k == TVK_CONST {
        tvt_puthex(tvt_ta(t));
        return 0;
    }
    if k == TVK_VAR {
        put('v');
        put_num(tvt_ta(t));
        put('.');
        put_num(tvt_tb(t));
        put('.');
        if dep == 0 || tvt_ta(t) != TVV_LOAD {
            put_num(tvt_tc(t));
            return 0;
        }
        put('[');
        tvt_put(dep - 1, tvt_tc(t));
        put(']');
        return 0;
    }
    if dep == 0 {
        put('#');
        put_num(t);
        return 0;
    }
    if k == TVK_LIN {
        put('(');
        tvt_puthex(tvt_ta(t));
        put('*');
        tvt_put(dep - 1, tvt_tb(t));
        put(' ');
        put('+');
        put(' ');
        tvt_put(dep - 1, tvt_tc(t));
        put(')');
        return 0;
    }
    tvt_putkind(k);
    put('(');
    tvt_put(dep - 1, tvt_ta(t));
    if k != TVK_BOOL && k != TVK_NOTP && k != TVK_EQ && k != TVK_BSWAP {
        put(',');
        tvt_put(dep - 1, tvt_tb(t));
    }
    put(')');
    return 0;
}


// Does term t (to depth dep) read memory (a LOAD unknown)?
@rec(8) fn tvt_hasload(dep: u64, t: u64) -> u64 {
    let k = tvt_kind(t);
    if k == TVK_VAR {
        return tvt_ta(t) == TVV_LOAD;
    }
    if k == TVK_CONST || k == TVK_PF || k == TVK_PT || k == 0 || dep == 0 {
        return 0;
    }
    if tvt_hasload(dep - 1, tvt_ta(t)) {
        return 1;
    }
    if k == TVK_LIN || k == TVK_BOOL || k == TVK_NOTP || k == TVK_EQ || k == TVK_BSWAP {
        if k == TVK_LIN {
            return tvt_hasload(dep - 1, tvt_tb(t)) || tvt_hasload(dep - 1, tvt_tc(t));
        }
        return 0;
    }
    return tvt_hasload(dep - 1, tvt_tb(t));
}
