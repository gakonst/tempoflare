// v3_r3p.tl: the r3 root engine's provider (store/r3.tl's seam, docs/engine/r3.md
// "The provider seam") over datadir v2, prefix v3p_. STATE_FILES=disk3 links it
// with r3 (node/state_disk3_r3.tl starts r3 over it).
//
// It runs in r3's workers, forked when r3 starts (node/state_disk3_r3.tl
// d3r_start), and answers from what each inherited: v2's tries (the summaries
// of every prefix down to each trie's bucket depth D), its page index and its
// delta layers as of the fork, and the datadir's fd. That view is exactly r3's
// base (the store's finalized state when r3 started), so summaries and leaves
// always agree. The pages it names stay valid because each worker holds a
// reader epoch the node reserved for it before the fork (store/v2_merge.tl
// v2e_reserve / v2e_hold): the merger reuses no page and the delta ring no
// byte that a pinned view still names (docs/DISK_NODE.md 6.1, 9.3, 9.6). An
// inline engine (r3_start inline 1: the parent is worker 0) reads the node's
// live view instead, a finalized state at or after the base, which r3's
// consistency rule allows (every block the store finalized was streamed to
// r3 first).
//
// Answers, for the first d nibbles of key (st 0: the account trie, st 1: the
// storage trie of owner):
//   - d <= D: the level-d summary (EMPTY, LEAF with its value, or NODE: the
//     branch at depth lcp and its hash); a level-D summary whose key or value
//     v2 has not loaded yet (store/v2.tl v2_lazy: a LEAF's value, a NODE above
//     an extension) is answered from the bucket's leaves instead, so the
//     provider never rewrites a summary;
//   - d > D (or a trie without buckets): the leaves under the prefix (one:
//     LEAF; more: LEAVES, at most R3_LVCAP, else their NODE built here).

@deterministic;

const V3P_LVB = 917504;           // R3_LVCAP * R3_LE

var v3p_slot: [u64; 16];          // the workers' reader slots (v2e_reserve's id + 1)
var v3p_held: u64;                // 1: this worker holds its slot
var v3p_n: u64;                   // the leaves of the last LEAVES answer (in v2's leaf array 0)
var v3p_ok: u64;                  // 1: they answer v3p_qst / v3p_qown / v3p_qkey / v3p_qd
var v3p_qst: u64;
var v3p_qd: u64;
var v3p_qown: [u8; 32];
var v3p_qkey: [u8; 32];
var v3p_sum: [u8; 80];            // a summary built from leaves (V2_SE)
var v3p_canary: u64;              // tests: 1 a NODE answer's hash is off by a bit, 2 no reader epoch held, 3 the layers read under given roots, 4 (node/state_disk3_r3.tl) no layer streamed at a restart
// counters (this process): summaries, leaf reads, leaves listed, builds
var v3p_n_sum: u64;
var v3p_n_lv: u64;
var v3p_n_leaves: u64;
var v3p_n_build: u64;

// In a forked worker: its reader slot held (once), so the pages and layers
// of its view stay. The inline engine reads the node's own view.
fn v3p_hold() -> u64 {
    if v3p_held == 1 || r3_inline == 1 || r3_isw == 0 || v3p_canary == 2 {
        return 0;
    }
    v3p_held = 1;
    let w = r3_w;
    if w < 16 && v3p_slot[w] != 0 {
        v2e_hold(v3p_slot[w]);
    }
    return 0;
}

// The first d nibbles of key as a number (d <= 15).
@span(key, 32) fn v3p_pre(key: u64, d: u64) -> u64 {
    if d == 0 || d > 15 {
        return 0;
    }
    return v2_k8(key) >> (64 - 4 * d);
}

// 1 when the first d nibbles of a and b are equal.
@span(a, 32, b, 32) fn v3p_same(a: u64, b: u64, d: u64) -> u64 {
    if pf_lcpn(a, b) >= d {
        return 1;
    }
    return 0;
}

// The leaves under the first d nibbles of key into v2's leaf array 0: their
// count (also v3p_n, remembered for r3p_leaves).
@span(owner, 32, key, 32) fn v3p_read(st: u64, owner: u64, key: u64, d: u64) -> u64 {
    let x = V2Idx.Fs;
    if st == 0 {
        x = V2Idx.Fa;
    }
    let dd = d;
    if dd > 15 {
        dd = 15;
    }
    let p = v3p_pre(key, dd);
    let n = v2_read_leaves(x, owner, v2_lo8(p, dd), v2_hi8(p, dd), 0);
    if d > 15 {
        // a deeper prefix: keep only the leaves under it
        let m = 0;
        let i = 0;
        while i < n && i < V2_LRCAP fuel V2_LRCAP {
            let l = v2_lrp(0, i);
            if v3p_same(l, key, d) == 1 {
                if m != i {
                    rlp_copy_from(v2_lrp(0, m), V2_LR, 0, l, V2_LR, 0, V2_LR);
                }
                m = wadd(m, 1);
            }
            i = i + 1;
        }
        n = m;
    }
    v3p_n = n;
    v3p_ok = 1;
    v3p_qst = st;
    v3p_qd = d;
    v2_cp32(bufaddr(v3p_qown), owner);
    v2_cp32(bufaddr(v3p_qkey), key);
    v3p_n_lv = wadd(v3p_n_lv, 1);
    return n;
}

// One leaf (v2's leaf record l) as a LEAF answer.
@span(l, V2_LR, out, R3_SB) fn v3p_leaf_out(l: u64, out: u64) -> u64 {
    let vl = pf_r64(l, V2_LR, 32);
    if vl > V2_VMAX || vl > R3_VMAX {
        return v2_halt(V2_HALT + 7);
    }
    v2_cp32(out, l);
    pf_w64(out, R3_SB, 88, vl);
    rlp_copy_from(out, R3_SB, 96, l, V2_LR, 40, vl);
    return R3Sum.Leaf;
}

// A NODE answer: a sample key under the prefix, the branch depth b and the
// branch's hash (its reference is 0xa0 || hash: a branch of two or more
// keccak-keyed leaves is never inline).
@span(sample, 32, h, 32, out, R3_SB) fn v3p_node_out(sample: u64, b: u64, h: u64, out: u64) -> u64 {
    if b >= 64 {
        return v2_halt(V2_HALT + 8);
    }
    v2_cp32(out, sample);
    pf_w64(out, R3_SB, 32, b);
    pf_w64(out, R3_SB, 40, 33);
    pf_w8(out, R3_SB, 48, 0xa0);
    rlp_copy_from(out, R3_SB, 49, h, 32, 0, 32);
    if v3p_canary == 1 {
        pf_w8(out, R3_SB, 49, pf_r8(out, R3_SB, 49) ^ 1);
    }
    return R3Sum.Node;
}

// The answer from the leaves under the prefix.
@span(owner, 32, key, 32, out, R3_SB) fn v3p_from_leaves(st: u64, owner: u64, key: u64, d: u64, out: u64) -> u64 {
    let n = v3p_read(st, owner, key, d);
    if n == 0 {
        return R3Sum.Empty;
    }
    if n == 1 {
        return v3p_leaf_out(v2_lrp(0, 0), out);
    }
    if n <= R3_LVCAP {
        return R3Sum.Leaves;
    }
    // too many to list: their branch, built here
    v3p_ok = 0;
    let s = bufaddr(v3p_sum);
    v2_build(66, 0, 0, n, d, s);
    v3p_n_build = wadd(v3p_n_build, 1);
    if v2_s_kind(s) != V2Kind.Node {
        return v2_halt(V2_HALT + 8);
    }
    return v3p_node_out(mpt_sl(s, V2_SE, 32, 32), v2_s_lcp(s), mpt_sl(s, V2_SE, 0, 32), out);
}

// Under given roots (store/v2_wal.tl v2_given_begin) v2's summaries are the
// pages' state, not the delta layers': every answer then reads the pages
// alone (v2l_off), a state at or after r3's base whose summaries and leaves
// agree. r3 is told every write of the layers above them (at its start:
// node/state_disk3_r3.tl d3s_catchup), so it never asks about a prefix the
// layers changed.
@span(owner, 32, key, 32, out, R3_SB) fn r3p_sum(st: u64, owner: u64, key: u64, d: u64, out: u64) -> u64 {
    let off0 = v2l_off;
    if v2g_on == 1 && v3p_canary != 3 {
        v2l_off = 1;
    }
    let k = v3p_sum1(st, owner, key, d, out);
    v2l_off = off0;
    return k;
}

@span(owner, 32, key, 32, buf, V3P_LVB) fn r3p_leaves(st: u64, owner: u64, key: u64, d: u64, buf: u64, cap: u64) -> u64 {
    let off0 = v2l_off;
    if v2g_on == 1 && v3p_canary != 3 {
        v2l_off = 1;
    }
    let n = v3p_leaves1(st, owner, key, d, buf, cap);
    v2l_off = off0;
    return n;
}

// v2's bucket depth of a trie (r3's bucket records, store/r3.tl r3_bk_*;
// store/v2_merge.tl v2g_buckets): only under given roots, where v2's
// summaries are the pages' state, r3's base exactly, in a forked worker's
// view (an inline engine reads the node's live view, whose summaries can be
// later than r3's base: no records there).
@span(owner, 32) fn r3p_depth(st: u64, owner: u64) -> u64 {
    if v2g_on == 0 || r3_inline == 1 {
        return 0;
    }
    v3p_hold();
    let t = 0;
    if st == 1 {
        t = v2_trie_find(owner);
        if t == V2_NONE {
            return 0;
        }
    }
    let d = v2_tr_d(v2_trp(t));
    if d > 6 {
        return 0;
    }
    return d;
}

// The leaf count of the level-d bucket of key in that trie at the base.
@span(owner, 32, key, 32) fn r3p_cnt(st: u64, owner: u64, key: u64, d: u64) -> u64 {
    if r3p_depth(st, owner) != d || d == 0 {
        return 0;
    }
    let t = 0;
    if st == 1 {
        t = v2_trie_find(owner);
        if t == V2_NONE {
            return 0;
        }
    }
    let b = bswap(pf_r64(key, 32, 0)) >> (64 - 4 * d);
    return v2_s_cnt(v2_sp(t, d, b));
}

@span(owner, 32, key, 32, out, R3_SB) fn v3p_sum1(st: u64, owner: u64, key: u64, d: u64, out: u64) -> u64 {
    v3p_hold();
    v3p_ok = 0;
    if d == 0 || d > 64 {
        return v2_halt(V2_HALT + 8);
    }
    let t = 0;
    if st == 1 {
        t = v2_trie_find(owner);
    }
    let dt = 0;
    if t != V2_NONE {
        dt = v2_tr_d(v2_trp(t));
    }
    if t == V2_NONE || dt == 0 || d > dt || dt > V2_DMAX {
        return v3p_from_leaves(st, owner, key, d, out);
    }
    v3p_n_sum = wadd(v3p_n_sum, 1);
    let s = v2_sp(t, d, v3p_pre(key, d));
    let kind = v2_s_kind(s);
    if kind == V2Kind.Empty {
        return R3Sum.Empty;
    }
    let known = load8(s + 66);
    if kind == V2Kind.Leaf {
        if known != 1 {
            return v3p_from_leaves(st, owner, key, d, out);
        }
        let vp = v2_vp(pf_r64(s, V2_SE, 72));
        let vl = pf_r64(vp, V2_VE, 0);
        if vl > V2_VMAX || vl > R3_VMAX {
            return v2_halt(V2_HALT + 7);
        }
        v2_cp32(out, mpt_sl(s, V2_SE, 32, 32));
        pf_w64(out, R3_SB, 88, vl);
        rlp_copy_from(out, R3_SB, 96, vp, V2_VE, 8, vl);
        return R3Sum.Leaf;
    }
    let lcp = v2_s_lcp(s);
    if lcp < d {
        return v2_halt(V2_HALT + 8);
    }
    if lcp == d {
        // a branch right here: any key under the prefix names it
        return v3p_node_out(key, lcp, mpt_sl(s, V2_SE, 0, 32), out);
    }
    if known != 1 {
        return v3p_from_leaves(st, owner, key, d, out);
    }
    return v3p_node_out(mpt_sl(s, V2_SE, 32, 32), lcp, mpt_sl(s, V2_SE, 0, 32), out);
}

@span(owner, 32, key, 32, buf, V3P_LVB) fn v3p_leaves1(st: u64, owner: u64, key: u64, d: u64, buf: u64, cap: u64) -> u64 {
    v3p_hold();
    let n = v3p_n;
    if v3p_ok == 0 || v3p_qst != st || v3p_qd != d || v2_eq32(bufaddr(v3p_qown), owner) == 0 || v2_eq32(bufaddr(v3p_qkey), key) == 0 {
        n = v3p_read(st, owner, key, d);
    }
    v3p_ok = 0;
    if n > cap || n > R3_LVCAP {
        return v2_halt(V2_HALT + 11);
    }
    let i = 0;
    while i < n && i < R3_LVCAP fuel 4096 {
        let l = v2_lrp(0, i);
        let vl = pf_r64(l, V2_LR, 32);
        if vl > V2_VMAX || vl > R3_VMAX {
            return v2_halt(V2_HALT + 7);
        }
        let e = i * R3_LE;
        rlp_copy_from(buf, V3P_LVB, e, l, V2_LR, 0, 32);
        pf_w64(buf, V3P_LVB, e + 32, vl);
        rlp_copy_from(buf, V3P_LVB, e + 40, l, V2_LR, 40, vl);
        i = i + 1;
    }
    v3p_n_leaves = wadd(v3p_n_leaves, n);
    return n;
}

// Counters of this process: 0 summaries answered, 1 leaf reads, 2 leaves
// listed, 3 branches built from leaves.
@total fn v3p_stat(i: u64) -> u64 {
    if i == 0 {
        return v3p_n_sum;
    }
    if i == 1 {
        return v3p_n_lv;
    }
    if i == 2 {
        return v3p_n_leaves;
    }
    return v3p_n_build;
}


// --- r3 over the pages under given roots: the layers streamed ------------------

var v3p_cb: [u8; 136];

// Under given roots r3 (re)starts over the pages alone (the provider reads
// nothing else): the first n layers of this process's view (finalized ones
// first, oldest first) streamed into r3 so its state is the pages' plus
// those layers: per layer its accounts (a wipe as r3_delacct, a put as
// r3_acct of its fields; an account listed for its slots alone sends
// nothing), then its slots by hashed key (zero deletes). Each layer is a
// block's post-state over the one before, so streaming them in order makes
// their state. The records streamed.
fn v3p_catchup(n: u64) -> u64 {
    // r3's producer only (store/r3.tl r3_prod; site 7: this catch-up)
    let p = r3_prod(7);
    let m = 0;
    let l = 0;
    let b = bufaddr(v3p_cb);
    while l < n && l < v2l_count() && l < V2L_LCAP fuel V2L_LCAP {
        let na = v2l_na(l);
        let q = 0;
        while q < na && q < V2_SACAP fuel V2_SACAP {
            let e = v2l_ae(l, q);
            let op = pf_r64(e, V2L_AE, 208);
            let hk = mpt_sl(e, V2L_AE, 0, 32);
            if (op & V2_OP_WIPE) != 0 {
                r3_delacct(p, hk);
                m = wadd(m, 1);
            }
            if (op & V2_OP_PUT) != 0 {
                v2_ar_out(mpt_sl(e, V2L_AE, 0, PF_AR), b);
                r3_acct(p, hk, load64(b), mpt_sl(b, 136, 8, 32), mpt_sl(b, 136, 40, 32), mpt_sl(b, 136, 104, 32));
                m = wadd(m, 1);
            }
            q = q + 1;
        }
        let ns = v2l_ns(l);
        let i = 0;
        while i < ns && i < V2_SSCAP fuel V2_SSCAP {
            let r = v2l_se(l, i);
            r3_slot(p, mpt_sl(r, V2_SSE, 0, 32), mpt_sl(r, V2_SSE, 32, 32), mpt_sl(r, V2_SSE, 64, 32));
            m = wadd(m, 1);
            i = i + 1;
        }
        l = l + 1;
    }
    return m;
}

// r3's eviction (store/r3.tl r3_evict), in a forked worker: its view moved
// to the store's newest generation (pages alone, as at its fork: under given
// roots every layer is merged before the workers fork), which must be at
// least view, the generation the producer names (one whose pages hold every
// block up to the eviction's close). 0, or 1 when it cannot be: an inline
// engine (it reads the node's live view), no reader slot, or no generation
// that new. Counted (v3p_n_adv).
var v3p_n_adv: u64;

fn r3p_advance(view: u64) -> u64 {
    if r3_inline == 1 || r3_isw == 0 {
        return 1;
    }
    v3p_hold();
    let w = r3_w;
    if w >= 16 || v3p_slot[w] == 0 || v3p_canary == 2 {
        return 1;
    }
    if v2_gen < view && v2e_advance_gen(v3p_slot[w]) != 0 {
        return 1;
    }
    if v2_gen < view {
        return 1;
    }
    // the leaves of the last answer are of the old view
    v3p_ok = 0;
    v3p_n_adv = wadd(v3p_n_adv, 1);
    return 0;
}
unitless r3p_advance.view "the provider's own view token (disk3: a store generation; the test driver: a slot index), not a quantity";
