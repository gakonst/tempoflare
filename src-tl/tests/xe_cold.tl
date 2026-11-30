// xe's cold tier stub (src-tl/xe/xe_cold_mem.tl) against the backend it
// wraps: random blocks of storage writes, account changes and new accounts
// over store/state.tl, applied either directly in their order (mode 1) or
// as xe would (mode 0): each key's final value of the block, interned in
// the key table (src-tl/xe/xe_st.tl), its old value from xc_fill, account
// groups as the owner's own entries first and slots through a shard slice,
// then xc_block. Every third block in mode 0 is undone (xc_undo: the root
// must be the parent's again) and applied again (the same root). Both
// modes print one line per block, its number and state root, so their
// outputs are the same file (src-tl/tests/xe_cold.run).
//
//   xe_cold mode [seed] [blocks] [ops]

// The node/iface.tl seam's results (a state backend, the precompile
// dispatch): node/iface.tl declares them, and a program that links a
// stub in its place declares the same enum.
enum IfRes {
    Ok,
    Unavailable,
    Invalid,
    NotPrecompile,
}
var if_nonce: u64;
var if_rec: u64;
var if_code: u64;
var if_shint: u64;
var if_code_len: u64;

const XC_NA = 12;         // accounts 0..7 exist at genesis, 8..11 appear later
const XC_NG = 8;
const XC_NS = 8;
const XC_NK = 96;         // XC_NA * XC_NS

var xc_rng: [u8; 8];
var xc_addr: [u8; 240];   // XC_NA x 20
var xc_slot: [u8; 256];   // XC_NS x 32
var xc_v: [u8; 32];
var xc_o: [u8; 32];
var xc_r: [u8; 32];
var xc_prev: [u8; 32];
var xc_root: [u8; 32];
var xc_fv: [u8; 3072];    // final slot values, XC_NK x 32
var xc_fs: [u64; 96];     // slot touched this block
var xc_fa: [u64; 12];     // account touched this block
var xc_fn: [u64; 12];     // its final nonce
var xc_fb: [u8; 384];     // its final balance, XC_NA x 32
var xc_bad: u64;
var xd_q: u64;               // the shard ring (slots)

fn xd_fail(what: u64, b: u64) -> u64 {
    mv_put('M'); mv_put(' '); mv_num(what); mv_put(' '); mv_num(b); mv_put(10);
    xc_bad = wadd(xc_bad, 1);
    return 0;
}

@span(addr20, 20) fn bk_state_exists(addr20: u64) -> u64 {
    let a = st_aget(addr20);
    if a == 0 {
        return 0;
    }
    return load64(st_ar(a) + ST_A_EXISTS);
}

@pre(n > 0) fn xd_below(n: u64) -> u64 {
    return kvr_below(bufaddr(xc_rng), n);
}

@span(return, 20) @pre(a < XC_NA) fn xd_ap(a: u64) -> u64 { return bufaddr(xc_addr) + 20 * a; }
@span(return, 32) @pre(s < XC_NS) fn xd_sp(s: u64) -> u64 { return bufaddr(xc_slot) + 32 * s; }
@span(return, 32) @pre(k < XC_NK) fn xd_fvp(k: u64) -> u64 { return bufaddr(xc_fv) + 32 * k; }
@span(return, 32) @pre(a < XC_NA) fn xd_fbp(a: u64) -> u64 { return bufaddr(xc_fb) + 32 * a; }

// A random value: zero one time in five, else 1..2^40.
@span(p, 32) fn xd_val(p: u64) -> u64 {
    if xd_below(5) == 0 {
        return xc_word(p, 0);
    }
    return xc_word(p, wadd(1, xd_below(1099511627776)));
}

@span(p, 32) fn xd_hex(p: u64) -> u64 {
    let i = 0;
    while i < 32 fuel 32 {
        let c = load8(p + i);
        let h = c >> 4;
        let l = c & 15;
        if h < 10 { mv_put('0' + h); } else { mv_put('a' + h - 10); }
        if l < 10 { mv_put('0' + l); } else { mv_put('a' + l - 10); }
        i = i + 1;
    }
    return 0;
}

@span(a, 32, b, 32) fn xd_eq(a: u64, b: u64) -> u64 {
    if load64(a) == load64(b) && load64(a + 8) == load64(b + 8) && load64(a + 16) == load64(b + 16) && load64(a + 24) == load64(b + 24) {
        return 1;
    }
    return 0;
}

// One op of block b (the same draws in both modes): mode 1 applies it, mode
// 0 records the key's final value.
fn xd_op(mode: u64) -> u64 {
    if xd_below(4) == 0 {
        let a = xd_below(XC_NA);
        if a >= XC_NA {
            return 0;
        }
        let n = xd_below(1000);
        xc_word(bufaddr(xc_v), wadd(1, xd_below(1000000000)));
        if mode == 1 {
            bk_state_set_account(xd_ap(a), n, bufaddr(xc_v), bufaddr(st_keb));
            return 0;
        }
        xc_fa[a] = 1;
        xc_fn[a] = n;
        xs_cp32(xd_fbp(a), bufaddr(xc_v));
        return 0;
    }
    // storage only on genesis accounts (always present)
    let a = xd_below(XC_NG);
    let s = xd_below(XC_NS);
    if a >= XC_NG || s >= XC_NS {
        return 0;
    }
    xd_val(bufaddr(xc_v));
    if mode == 1 {
        bk_state_sstore(xd_ap(a), xd_sp(s), bufaddr(xc_v));
        return 0;
    }
    let k = a * XC_NS + s;
    xc_fs[k] = 1;
    xs_cp32(xd_fvp(k), bufaddr(xc_v));
    return 0;
}

// Mode 0's write set for block b: the accounts first (the owner's own
// entries), then the slots through slice 0. 0, or 1 on a refusal.
fn xd_emit(b: u64) -> u64 {
    let o = xs_own(1);
    let w = xw_begin(o, b);
    if w == 0 {
        return 1;
    }
    let a = 0;
    while a < XC_NA fuel 12 {
        if xc_fa[a] == 1 {
            let z = bufaddr(xc_o);
            let kb = xk_intern(o, xd_ap(a), bufaddr(xc_r), XsKind.ABal);
            let kn = kb;
            let kc = kb;
            if kb == 0 {
                xw_end(w);
                return 1;
            }
            xc_fill(o, kb, XsKind.ABal, z);
            xw_put(w, kb, XsKind.ABal, xd_fbp(a), z);
            xc_fill(o, kn, XsKind.ANonce, z);
            xc_word(bufaddr(xc_v), xc_fn[a]);
            xw_put(w, kn, XsKind.ANonce, bufaddr(xc_v), z);
            xc_fill(o, kc, XsKind.ACh, z);
            xw_put(w, kc, XsKind.ACh, bufaddr(st_keb), z);
        }
        a = a + 1;
    }
    // the slots through the shard ring (this process plays both ends)
    let p = xq_prod(xd_q, 1);
    let f = xq_reserve(p, XC_NK);
    if f == 0 {
        xw_end(w);
        return 1;
    }
    let nf = xq_free_n(f);
    let i = 0;
    let k = 0;
    while k < XC_NK fuel 96 {
        if xc_fs[k] == 1 && i < nf {
            let kid = xk_intern(o, xd_ap(k / XC_NS), xd_sp(k % XC_NS), XsKind.Slot);
            xc_fill(o, kid, XsKind.Slot, bufaddr(xc_o));
            xw_se_set(xq_slot(p, f, i, XS_SLE), kid, XsKind.Slot, xd_fvp(k), bufaddr(xc_o));
            i = i + 1;
        }
        k = k + 1;
    }
    xq_pub(p, f, i);
    xw_take(w, xq_cons(xd_q, 2), i);
    xk_hseal(o);
    xw_end(w);
    return 0;
}

// Mode 2: an account with a TIP-1108 commitment removed through the write
// set (its group with ACH zero, then the ACC its removal zeroes, carrying
// the old commitment): the root is the direct removal's, and the undo
// brings the account and its commitment back (docs/engine/state_iface.md
// section 3: that ACC applies nothing).
var xd_cc: [u8; 32];
var xd_c2: [u8; 32];
var xd_r0: [u8; 32];
var xd_r1: [u8; 32];
fn xd_acc() -> u64 {
    st_begin_any(0);
    xc_word(bufaddr(xc_v), 1000);
    bk_state_set_account(xd_ap(0), 1, bufaddr(xc_v), bufaddr(st_keb));
    bk_state_sstore(xd_ap(0), xd_sp(0), bufaddr(xc_v));
    xc_word(bufaddr(xc_v), 77);
    bk_state_set_account(xd_ap(8), 5, bufaddr(xc_v), bufaddr(st_keb));
    xc_word(bufaddr(xd_cc), 4242);
    bk_state_set_config_commitment(xd_ap(8), bufaddr(xd_cc));
    state_root(bufaddr(xd_r0));
    st_commit_one();
    st_begin_any(1);
    let o = xs_own(3);
    let w = xw_begin(o, 1);
    if w == 0 {
        return xd_fail(20, 1);
    }
    let off = xw_off();
    let kb = xk_intern(o, xd_ap(8), bufaddr(xc_r), XsKind.ABal);
    if kb == 0 {
        xw_end(w);
        return xd_fail(21, 1);
    }
    xk_hseal(o);
    xs_zero32(bufaddr(xc_v));
    xc_fill(o, kb, XsKind.ABal, bufaddr(xc_o));
    xw_put(w, kb, XsKind.ABal, bufaddr(xc_v), bufaddr(xc_o));
    xc_fill(o, kb, XsKind.ANonce, bufaddr(xc_o));
    xw_put(w, kb, XsKind.ANonce, bufaddr(xc_v), bufaddr(xc_o));
    xc_fill(o, kb, XsKind.ACh, bufaddr(xc_o));
    xw_put(w, kb, XsKind.ACh, bufaddr(xc_v), bufaddr(xc_o));
    xc_fill(o, kb, XsKind.Acc, bufaddr(xc_o));
    xw_put(w, kb, XsKind.Acc, bufaddr(xc_v), bufaddr(xc_o));
    let cnt = xw_end(w);
    if xc_block(o, off, cnt) != IfRes.Ok {
        xd_fail(22, 1);
    }
    state_root(bufaddr(xd_r1));
    if xc_undo(o, off, cnt) != IfRes.Ok {
        xd_fail(23, 1);
    }
    state_root(bufaddr(xc_root));
    if xd_eq(bufaddr(xc_root), bufaddr(xd_r0)) == 0 {
        xd_fail(24, 1);
    }
    bk_state_config_commitment(xd_ap(8), bufaddr(xd_c2));
    if xd_eq(bufaddr(xd_c2), bufaddr(xd_cc)) == 0 {
        xd_fail(25, 1);
    }
    bk_state_destroy(xd_ap(8));
    state_root(bufaddr(xc_root));
    if xd_eq(bufaddr(xc_root), bufaddr(xd_r1)) == 0 {
        xd_fail(26, 1);
    }
    st_commit_one();
    mv_put('a'); mv_put('c'); mv_put('c'); mv_put(' '); mv_num(xc_bad); mv_put(10);
    mv_flush();
    if xc_bad != 0 {
        return 1;
    }
    return 0;
}

fn main() -> u64 {
    let mode = mv_argnum(1, 0);
    let seed = mv_argnum(2, 1);
    let blocks = mv_argnum(3, 60);
    let ops = mv_argnum(4, 40);
    if ops == 0 || ops > 100000 {
        ops = 40;
    }
    st_config(64, 4096, 4, 4096);
    st_init();
    if xs_plan(1024, 4096) != 0 || xm_open(XO_POP) != 0 {
        return 3;
    }
    if xs_open(1024, 4096) != 0 {
        return 3;
    }
    xd_q = xq_new(1024, XS_SLE, 1, 1, 0);
    xq_set_role(1);
    kvr_seed(bufaddr(xc_rng), seed);
    let i = 0;
    while i < 240 fuel 240 {
        xc_addr[i] = kvr_next(bufaddr(xc_rng)) & 255;
        i = i + 1;
    }
    i = 0;
    while i < 256 fuel 256 {
        xc_slot[i] = kvr_next(bufaddr(xc_rng)) & 255;
        i = i + 1;
    }
    xs_zero32(bufaddr(xc_r));
    if mode == 2 {
        return xd_acc();
    }
    // genesis: accounts 0..7, each with every slot set, directly in both modes
    st_begin_any(0);
    let a = 0;
    while a < XC_NG fuel 8 {
        xc_word(bufaddr(xc_v), wadd(1000, a));
        bk_state_set_account(xd_ap(a), a, bufaddr(xc_v), bufaddr(st_keb));
        let s = 0;
        while s < XC_NS fuel 8 {
            xc_word(bufaddr(xc_v), wadd(wmul(a, 100), wadd(s, 1)));
            bk_state_sstore(xd_ap(a), xd_sp(s), bufaddr(xc_v));
            s = s + 1;
        }
        a = a + 1;
    }
    state_root(bufaddr(xc_prev));
    st_commit_one();
    mv_num(0); mv_put(' '); xd_hex(bufaddr(xc_prev)); mv_put(10);
    let b = 1;
    while b <= blocks && b < 100000 fuel 100000 {
        st_begin_any(b);
        i = 0;
        while i < XC_NK fuel 96 {
            xc_fs[i] = 0;
            i = i + 1;
        }
        i = 0;
        while i < XC_NA fuel 12 {
            xc_fa[i] = 0;
            i = i + 1;
        }
        let n = xd_below(ops);
        i = 0;
        while i < n && i < 1000000 fuel 1000000 {
            xd_op(mode);
            i = i + 1;
        }
        if mode == 0 {
            if xd_emit(b) != 0 {
                xd_fail(1, b);
            }
            let o = xs_own(2);
            let off = xw_off();
            let cnt = wsub(xw_head(), off);
            if xc_block(o, off, cnt) != IfRes.Ok {
                xd_fail(2, b);
            }
            state_root(bufaddr(xc_root));
            if b % 3 == 0 {
                if xc_undo(o, off, cnt) != IfRes.Ok {
                    xd_fail(3, b);
                }
                state_root(bufaddr(xc_r));
                if xd_eq(bufaddr(xc_r), bufaddr(xc_prev)) == 0 {
                    xd_fail(4, b);
                }
                if xc_block(o, off, cnt) != IfRes.Ok {
                    xd_fail(5, b);
                }
                state_root(bufaddr(xc_r));
                if xd_eq(bufaddr(xc_r), bufaddr(xc_root)) == 0 {
                    xd_fail(6, b);
                }
                xs_zero32(bufaddr(xc_r));
            }
            // the block commits at once here: release its range, free its
            // slot keys (reclaimed two blocks later, or revived first)
            xs_set_committed(o, wsub(b, 1));
            xw_release(o, wadd(off, cnt));
            let j = 0;
            while j < cnt && j < 4096 fuel 4096 {
                let kid = xw_kid(wadd(off, j));
                if xw_kind(wadd(off, j)) == XsKind.Slot && xk_freed(kid) == 0 {
                    xk_free(o, kid, b);
                }
                j = j + 1;
            }
            if b > 2 {
                xk_reclaim(o, b - 2);
            }
        } else {
            state_root(bufaddr(xc_root));
        }
        st_commit_one();
        xs_cp32(bufaddr(xc_prev), bufaddr(xc_root));
        mv_num(b); mv_put(' '); xd_hex(bufaddr(xc_root)); mv_put(10);
        b = b + 1;
    }
    mv_flush();
    if xc_bad != 0 {
        return 1;
    }
    return 0;
}
