// The voter-to-model refinement shared by the Simplex voter drivers
// (drivers/simplex_dst.tl, the random DST, and drivers/sx_mc.tl, the
// explicit-state checker): model block digests, the hook context check,
// and bringing a model node to the view its voter entered (model_reach).
// Build after proto/simplex.tl and consensus/simplex.tl.
//
// model_reach counts the model steps it took in mr_cnt (K_ADV, K_JUMP and
// K_FIN by kind, MR_NOVOTE for leaving a notarized view without a vote).

const DNONE = 18446744073709551615;
@range(VMAX) var dviews: u64;
var d_diff: u64;
var d_hook: u64;
var d_dig: [u8; 64];
var d_first_diff: u64;
const MR_NOVOTE = 6;
var mr_cnt: [u64; 8];

// Digest of model block b: id (8 bytes LE), a marker, zeros.
@span(return, 32) fn dig_of(b: u64) -> u64 {
    let a = mem_sl(bufaddr(d_dig), 64, 0, 32);
    let i = 0;
    while i < 32 fuel 32 {
        mem_st8(a, 32, i, 0);
        i = i + 1;
    }
    mem_put_le64(mem_sl(a, 32, 0, 8), b);
    mem_st8(a, 32, 8, 0x7e);
    return a;
}

@span(dig, 32) fn blk_of(dig: u64) -> u64 {
    return mem_get_le64(mem_sl(dig, 32, 0, 8));
}

// The view of model block b (b must be one: halts otherwise).
fn bview(b: u64) -> u64 {
    if b >= MAXB {
        rt_fatal(70);
        return 0;
    }
    return b_view[b];
}

// A digest the voter hands out without a span (sx_notarized_dig: genesis,
// a proposal, the finalized or anchor digest, an older anchor): the same 32
// bytes, as a span of the voter mapping that holds them (halts if none).
// pd's offset in the n bytes at base when its 32 bytes lie there, else
// DNONE.
fn dsx_off(base: u64, n: u64, pd: u64) -> u64 {
    if pd < base || n < 32 || pd - base > n - 32 {
        return DNONE;
    }
    return pd - base;
}

@span(return, 32) fn dsx_dig(pd: u64) -> u64 {
    let g = sx_mem_m();
    let o = dsx_off(g, SX_IDN, pd);
    if o != DNONE {
        return mem_sl(g, SX_IDN, o, 32);
    }
    let d = sx_dig_m();
    o = dsx_off(d, SX_DIGN, pd);
    if o != DNONE {
        return mem_sl(d, SX_DIGN, o, 32);
    }
    let f = sx_findig_m();
    o = dsx_off(f, SX_IDN, pd);
    if o != DNONE {
        return mem_sl(f, SX_IDN, o, 32);
    }
    let a = sx_anc_dig_m();
    o = dsx_off(a, SX_IDN, pd);
    if o != DNONE {
        return mem_sl(a, SX_IDN, o, 32);
    }
    let sa = sa_dig_m();
    o = dsx_off(sa, SX_SAN, pd);
    if o != DNONE {
        return mem_sl(sa, SX_SAN, o, 32);
    }
    rt_fatal(70);
    return mem_sl(g, SX_IDN, 0, 32);
}

// The voter's hook context (sx_hook_*) must name the call's view, the
// parent's view and the view's leader (the model's leader; the voter itself
// when proposing); a mismatch is a differential failure (code 70).
fn dhook(v: u64, pv: u64, leader: u64) -> u64 {
    d_hook = mem_inc(d_hook);
    if sx_hook_epoch != 0 || sx_hook_view != v || sx_hook_parent_view != pv || sx_hook_leader != leader {
        diff_fail(70);
    }
    return 0;
}

fn diff_fail(code: u64) -> u64 {
    if d_diff == 0 {
        d_first_diff = code;
    }
    d_diff = mem_inc(d_diff);
    return 0;
}

// Whether model node j knows view v equivocated against block b: its own
// notarize, or the leader's, is for another block of v.
@pre(j < N && v <= VMAX) fn model_equivocated(j: u64, v: u64, b: u64) -> u64 {
    let own = s_notar[j * VS + v];
    if own != 0 && own != b {
        return 1;
    }
    let c = v_first[v];
    let ce = v_end[v];
    while c < ce fuel MAXB {
        if c != b && k_notar(leader(v) % N, c) == 1 {
            return 1;
        }
        c = c + 1;
    }
    return 0;
}

// Bring model node j's view up to target through ADV, FIN or JUMP.
@pre(j < N) fn model_reach(j: u64, target: u64) -> u64 {
    let t = target;
    if t > dviews + 1 {
        t = dviews + 1;
    }
    let it = 0;
    while it < 64 fuel 64 {
        it = it + 1;
        let v = s_view[j];
        if v >= t {
            break;
        }
        if v > VMAX {
            // v < t <= dviews + 1
            rt_fatal(70);
            return 0;
        }
        let done = 0;
        // The furthest jump first (the voter jumps straight past a later
        // view that is notarized or nullified), then advance, then finalize.
        let w = t - 1;
        while w > v fuel 64 {
            if done == 0 && node_enabled(j, K_JUMP, w) == 1 {
                node_apply(j, K_JUMP, w);
                mr_cnt[K_JUMP] = mem_inc(mr_cnt[K_JUMP]);
                done = 1;
            }
            w = w - 1;
        }
        if done == 1 {
            continue;
        }
        if node_enabled(j, K_ADV, 0) == 1 {
            node_apply(j, K_ADV, 0);
            mr_cnt[K_ADV] = mem_inc(mr_cnt[K_ADV]);
            continue;
        }
        let b = v_first[v];
        let be = v_end[v];
        while b < be fuel MAXB {
            if done == 0 && notarized(b) == 1 && node_enabled(j, K_FIN, b) == 1 && s_null[j * VS + v] == 1 {
                node_apply(j, K_FIN, b);
                mr_cnt[K_FIN] = mem_inc(mr_cnt[K_FIN]);
                done = 1;
            }
            b = b + 1;
        }
        // The voter also leaves a notarized view without a finalize vote
        // when the view is already finalized (it needs no certification of
        // its own) or equivocated (its own or the leader's notarize names
        // another block: commonware's construct_finalize refuses): an
        // advance with no vote, which changes no knowledge.
        b = v_first[v];
        while b < be fuel MAXB {
            if done == 0 && notarized(b) == 1 && (finalized(b) == 1 || model_equivocated(j, v, b) == 1) {
                s_view[j] = v + 1;
                mr_cnt[MR_NOVOTE] = mem_inc(mr_cnt[MR_NOVOTE]);
                done = 1;
            }
            b = b + 1;
        }
        if done == 0 {
            // A voter that left the modelled views (on votes for a view
            // above dviews) has no model counterpart; only fail inside.
            if target <= dviews {
                diff_fail(100 + v);
            }
            return 0;
        }
    }
    if s_view[j] < t {
        // out of fuel (each pass raises s_view[j] or returns)
        rt_fatal(70);
    }
    return 1;
}

@deterministic;
