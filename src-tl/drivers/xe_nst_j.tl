// xe_nst_j.tl: xe's node-state journal accessors (xn_jn, xn_jmark, xn_jent)
// against the writes that made them, over STATE_FILES=full
// (src-tl/xe/xe_nst.tl over store/state.tl's undo journal) and disk3
// (src-tl/xe/xe_nst_d3.tl over store/v3_rt.tl's), built by
// tests/node/state_disk/build.sh with DRIVER and XSHIM; tests/node/
// state_disk3/xe_nst.sh runs both and diffs their roots.
//
//   xe_nst_j <blocks> <seed> <store> [canary] < genesis lines
//
// The genesis lines (A and S) and the store load as in drivers/
// node_state_disk.tl. Then blocks on the head, each committed: after the
// block opens, xn_jmark; random writes (slots, accounts, destroys, the same
// key again, values set back to their old ones) with checkpoints and
// reverts, reads between them; then every key the block still writes (net
// of reverts) must be listed from the mark on: an account written or
// destroyed as kind 1 of its address, a slot as kind 2 of its owner and
// key, or kind 1 of its owner (a destroy covers its slots); a write of the
// value a slot holds changes nothing and need not be. TL_XE=3's
// arena invalidation (src-tl/xe/xe_x3.tl x3_inv) relies on exactly that.
// Lines: "R <block> <root>" (alike in both modes), then "J blocks= written=
// listed= missed=" and exit 1 when missed > 0. canary 1 ignores the last
// journal entry, which must make a miss.
//
// Checked.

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
var if_shint: u64;               // node/iface.tl's slot-entry hint, which the backends set
var if_code: u64;
var if_code_len: u64;

const XNJ_NA = 24;                 // addresses
const XNJ_WMAX = 512;              // keys a block writes, at most
const XNJ_E = 75;

var xnj_rng: u64;
var xnj_addr: [u8; 480];           // XNJ_NA * 20
@capacity(24, drop) var xnj_na: u64;
var xnj_gs: [u8; 26624];           // 512 genesis slots: owner 20 | key 32
@capacity(512, drop) var xnj_gsn: u64;
var xnj_wk: [u64; 512];            // written key: 1 account, 2 slot, 3 destroy
var xnj_wa: [u8; 10240];           // its address (20 each)
var xnj_ws: [u8; 16384];           // its slot key (32 each)
@capacity(512, drop) var xnj_wn: u64;
var xnj_cp: [u64; 8];
var xnj_cw: [u64; 8];
var xnj_a: [u8; 20];
var xnj_k: [u8; 32];
var xnj_v: [u8; 32];
var xnj_v2: [u8; 32];
var xnj_r: [u8; 32];
var xnj_d: [u8; 32];
var xnj_kempty: [u8; 32];
var xnj_ga: [u8; 64];
var xnj_gb: [u8; 64];
var xnj_gc: [u8; 1048576];
var xnj_path: [u8; 4096];
var xnj_written: u64;
var xnj_listed: u64;
var xnj_missed: u64;
var xnj_txt: [u8; 48] = "J blocks=| written=| listed=| missed=|";

@total fn xnj_rand() -> u64 {
    let x = xnj_rng;
    x = x ^ (x << 13);
    x = x ^ (x >> 7);
    x = x ^ (x << 17);
    xnj_rng = x;
    return x;
}

@total fn xnj_below(n: u64) -> u64 {
    if n == 0 {
        return 0;
    }
    return xnj_rand() % n;
}

fn xnj_argn(i: u64, d: u64) -> u64 {
    if argc() <= i {
        return d;
    }
    let n = sys_argv_raw(i);
    if n > 32 {
        n = 32;
    }
    let v = 0;
    let j = 0;
    while j < n fuel 64 {
        let c = sys_arg[j];
        if c >= '0' && c <= '9' {
            v = wadd(wmul(v, 10), c - '0');
        }
        j = j + 1;
    }
    return v;
}

@span(return, 20) fn xnj_ap(i: u64) -> u64 {
    if i >= XNJ_NA {
        exit(XNJ_E);
    }
    return mpt_sl(bufaddr(xnj_addr), 480, i * 20, 20);
}

@span(return, 52) fn xnj_gp(i: u64) -> u64 {
    if i >= 512 {
        exit(XNJ_E);
    }
    return mpt_sl(bufaddr(xnj_gs), 26624, i * 52, 52);
}

@span(return, 20) fn xnj_wap(i: u64) -> u64 {
    if i >= XNJ_WMAX {
        exit(XNJ_E);
    }
    return mpt_sl(bufaddr(xnj_wa), 10240, i * 20, 20);
}

@span(return, 32) fn xnj_wsp(i: u64) -> u64 {
    if i >= XNJ_WMAX {
        exit(XNJ_E);
    }
    return mpt_sl(bufaddr(xnj_ws), 16384, i * 32, 32);
}

@span(a, 20, b, 20) fn xnj_eq20(a: u64, b: u64) -> u64 {
    if pf_r64(a, 20, 0) != pf_r64(b, 20, 0) || pf_r64(a, 20, 8) != pf_r64(b, 20, 8) || pf_r32(a, 20, 16) != pf_r32(b, 20, 16) {
        return 0;
    }
    return 1;
}

@span(a, 32, b, 32) fn xnj_eq32(a: u64, b: u64) -> u64 {
    let i = 0;
    while i < 32 fuel 4 {
        if pf_r64(a, 32, i) != pf_r64(b, 32, i) {
            return 0;
        }
        i = i + 8;
    }
    return 1;
}

// A written key noted: kind (1 account, 2 slot, 3 destroy), address a,
// slot k (kind 2).
@span(a, 20, k, 32) fn xnj_note(kind: u64, a: u64, k: u64) -> u64 {
    if xnj_wn >= XNJ_WMAX {
        return 0;
    }
    xnj_wk[xnj_wn] = kind;
    hd_copy(xnj_wap(xnj_wn), a, 20);
    hd_copy(xnj_wsp(xnj_wn), k, 32);
    xnj_wn = xnj_wn + 1;
    return 0;
}

// A random value: zero, small or random.
@span(p, 32) fn xnj_val(p: u64) -> u64 {
    pf_zero(p, 32);
    let r = xnj_below(3);
    if r == 1 {
        pf_w8(p, 32, 31, 1 + xnj_below(200));
    } else if r == 2 {
        pf_w64(p, 32, 0, xnj_rand());
        pf_w64(p, 32, 24, xnj_rand());
    }
    return 0;
}

// A slot key: a genesis slot's or a small one, into k; its owner into a.
@span(a, 20, k, 32) fn xnj_slot(a: u64, k: u64) -> u64 {
    if xnj_gsn > 0 && xnj_below(2) == 0 {
        let g = xnj_gp(xnj_below(xnj_gsn));
        hd_copy(a, mpt_sl(g, 52, 0, 20), 20);
        hd_copy(k, mpt_sl(g, 52, 20, 32), 32);
        return 0;
    }
    hd_copy(a, xnj_ap(xnj_below(XNJ_NA)), 20);
    pf_zero(k, 32);
    pf_w8(k, 32, 31, xnj_below(16));
    return 0;
}

fn xnj_ops(step: u64) -> u64 {
    let a = bufaddr(xnj_a);
    let k = bufaddr(xnj_k);
    let v = bufaddr(xnj_v);
    let ops = wadd(1, xnj_below(40));
    if ops > 40 {
        ops = 40;
    }
    let depth = 0;
    let o = 0;
    while o < ops fuel 64 {
        let r = xnj_below(20);
        if r < 9 {
            xnj_slot(a, k);
            if xnj_below(4) == 0 {
                // the value it has, or a value it had in this block
                state_sload(a, k, v);
            } else {
                xnj_val(v);
            }
            // a write that changes the value must be listed; one that
            // writes the value the slot holds changes nothing a reader sees
            let v0 = bufaddr(xnj_v2);
            state_sload(a, k, v0);
            let chg = 1;
            if xnj_eq32(v0, v) == 1 {
                chg = 0;
            }
            @ignore("a failed write is not noted in the journal model") if state_sstore(a, k, v) == IfRes.Ok && chg == 1 {
                xnj_note(2, a, k);
            }
        } else if r < 13 {
            hd_copy(a, xnj_ap(xnj_below(XNJ_NA)), 20);
            xnj_val(v);
            @ignore("a failed write is not noted in the journal model") if state_set_account(a, xnj_below(9), v, bufaddr(xnj_kempty)) == IfRes.Ok {
                xnj_note(1, a, k);
            }
        } else if r == 13 {
            hd_copy(a, xnj_ap(wadd(xnj_below(wsub(XNJ_NA, 8)), 8)), 20);
            // (a destroy of a missing account writes nothing)
            @ignore("a failed destroy is not noted in the journal model") if state_exists(a) != 0 && state_destroy(a) == IfRes.Ok {
                xnj_note(3, a, k);
            }
        } else if r < 16 {
            xnj_slot(a, k);
            state_sload(a, k, v);
        } else if r < 18 && depth < 8 {
            xnj_cp[depth] = state_checkpoint();
            xnj_cw[depth] = xnj_wn;
            depth = depth + 1;
        } else if depth > 0 && depth <= 8 {
            depth = depth - 1;
            if xnj_below(2) == 0 {
                state_revert(xnj_cp[depth]);
                xnj_wn = xnj_cw[depth];
            }
        }
        o = o + 1;
    }
    return 0;
}

// 1 when written key w is listed in the journal from m to n.
fn xnj_listed1(w: u64, m: u64, n: u64) -> u64 {
    if w >= XNJ_WMAX {
        return 0;
    }
    let a = bufaddr(xnj_a);
    let k = bufaddr(xnj_k);
    let wa = xnj_wap(w);
    let ws = xnj_wsp(w);
    let kind = xnj_wk[w];
    let i = m;
    while i < n fuel 8388608 {
        let t = xn_jent(i, a, k);
        if t == 1 && xnj_eq20(a, wa) == 1 {
            return 1;
        }
        if t == 2 && kind == 2 && xnj_eq20(a, wa) == 1 && xnj_eq32(k, ws) == 1 {
            return 1;
        }
        i = i + 1;
    }
    return 0;
}

fn xnj_check(m: u64, can: u64) -> u64 {
    let n = xn_jn();
    if can == 1 && n > m {
        n = n - 1;
    }
    if n > m {
        xnj_listed = wadd(xnj_listed, n - m);
    }
    let w = 0;
    while w < xnj_wn && w < XNJ_WMAX fuel XNJ_WMAX {
        xnj_written = wadd(xnj_written, 1);
        if xnj_listed1(w, m, n) == 0 {
            xnj_missed = wadd(xnj_missed, 1);
        }
        w = w + 1;
    }
    return 0;
}

@span(r, 32) fn xnj_line(b: u64, r: u64) -> u64 {
    put('R');
    put(' ');
    put_num(b);
    put(' ');
    let i = 0;
    while i < 32 fuel 32 {
        let c = pf_r8(r, 32, i);
        let h = c >> 4;
        let l = c & 15;
        if h < 10 { put('0' + h); } else { put('a' + h - 10); }
        if l < 10 { put('0' + l); } else { put('a' + l - 10); }
        i = i + 1;
    }
    put(10);
    return 0;
}

fn xnj_say(i: u64, v: u64) -> u64 {
    let s = bufaddr(xnj_txt);
    let n = 0;
    let p = 0;
    while p < 48 && n < i fuel 48 {
        if pf_r8(s, 48, p) == '|' {
            n = n + 1;
        }
        p = p + 1;
    }
    while p < 48 && pf_r8(s, 48, p) != '|' fuel 48 {
        put(pf_r8(s, 48, p));
        p = p + 1;
    }
    put_num(v);
    return 0;
}

fn xnj_genesis() -> u64 {
    read_in();
    let pa = bufaddr(xnj_ga);
    let pb = bufaddr(xnj_gb);
    let pc = bufaddr(xnj_gc);
    let it = 0;
    while it < 100000000 fuel 100000000 {
        it = it + 1;
        let tag = get_tag();
        if tag == 0 {
            break;
        }
        if tag == 'A' {
            get_hex(pa, 64);
            get_hex(pb, 64);
            let nonce = get_dec();
            let cl = get_hex(pc, 1048576);
            if cl > 1048576 {
                return pf_halt(XNJ_E);
            }
            prestate_account(mpt_sl(pa, 64, 0, 20), mpt_sl(pb, 64, 0, 32), nonce, mpt_sl(pc, 1048576, 0, cl), cl);
            if xnj_na < 8 {
                hd_copy(xnj_ap(xnj_na), mpt_sl(pa, 64, 0, 20), 20);
                xnj_na = xnj_na + 1;
            }
        } else if tag == 'S' {
            get_hex(pa, 64);
            let kl = get_hex(pb, 64);
            get_hex(pc, 1048576);
            prestate_slot(mpt_sl(pa, 64, 0, 20), mpt_sl(pb, 64, 0, 32), mpt_sl(pc, 1048576, 0, 32));
            if xnj_gsn < 512 && kl <= 32 {
                // the key as a 32-byte word (the line's bytes right-aligned)
                let g = xnj_gp(xnj_gsn);
                hd_copy(mpt_sl(g, 52, 0, 20), mpt_sl(pa, 64, 0, 20), 20);
                let gk = mpt_sl(g, 52, 20, 32);
                pf_zero(gk, 32);
                let q = 0;
                while q < kl && q < 32 fuel 32 {
                    pf_w8(gk, 32, wadd(wsub(32, kl), q), pf_r8(pb, 64, q));
                    q = q + 1;
                }
                xnj_gsn = xnj_gsn + 1;
            }
        } else {
            skip_line();
        }
    }
    return 0;
}

fn main() -> u64 {
    let blocks = xnj_argn(1, 100);
    xnj_rng = wadd(wmul(xnj_argn(2, 1), 2654435761), 0x9E3779B97F4A7C15);
    let can = xnj_argn(4, 0);
    st_keccak256(bufaddr(xnj_v2), 0, bufaddr(xnj_kempty));
    prestate_reset();
    xnj_genesis();
    if argc() <= 3 {
        return pf_halt(2);
    }
    let n = sys_argv_raw(3);
    if n == 0 || n > 4000 {
        return pf_halt(2);
    }
    pf_zero(bufaddr(xnj_path), 4096);
    rlp_copy_from(bufaddr(xnj_path), 4096, 0, bufaddr(sys_arg), 4096, 0, n);
    if prestate_load_file(bufaddr(xnj_path)) != 0 {
        return pf_halt(3);
    }
    prestate_reset();
    // fresh addresses after the genesis ones
    let i = xnj_na;
    while i < XNJ_NA fuel 24 {
        let p = xnj_ap(i);
        pf_zero(p, 20);
        pf_w64(p, 20, 0, wadd(0xC0FFEE, i));
        i = i + 1;
    }
    let root = bufaddr(xnj_r);
    let d = bufaddr(xnj_d);
    state_root(root);
    let b = 1;
    while b <= blocks && b < 1000000 fuel 1000000 {
        ovl_head(d);
        if ovl_open(d) != IfRes.Ok || state_begin_block(b, root) != IfRes.Ok {
            return pf_halt(4);
        }
        xnj_wn = 0;
        let m = xn_jmark();
        xnj_ops(b);
        xnj_check(m, can);
        state_root(root);
        pf_zero(d, 32);
        pf_w64(d, 32, 0, b);
        pf_w64(d, 32, 8, 0x4A4E);
        if ovl_seal(d) != IfRes.Ok || ovl_commit(d) != IfRes.Ok {
            return pf_halt(5);
        }
        xnj_line(b, root);
        b = b + 1;
    }
    xnj_say(0, blocks);
    xnj_say(1, xnj_written);
    xnj_say(2, xnj_listed);
    xnj_say(3, xnj_missed);
    put(10);
    flush();
    if xnj_missed > 0 {
        exit(1);
    }
    return 0;
}
